"""What looks wrong in an email, each with the evidence and what it means."""
import ipaddress
import re
import unicodedata
from dataclasses import dataclass

from .parse import domain_of, public_ip, url_domain

SEV = {"high": 0, "medium": 1, "low": 2}
FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com",
            "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "mail.com", "yandex.ru", "qq.com", "163.com",
            "freemail.example"}  # the last one is the practice emails' stand-in
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy"}
# brands that phishing often copies; the simulator adds its own made-up ones
BRANDS = {"paypal.com", "apple.com", "microsoft.com", "office.com", "google.com", "amazon.com", "netflix.com",
          "dhl.com", "fedex.com", "linkedin.com", "facebook.com", "instagram.com", "dbs.com.sg", "ocbc.com",
          "uob.com.sg", "singpass.gov.sg", "iras.gov.sg", "singpost.com", "shopee.sg", "lazada.sg", "grab.com"}
RISKY_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta", "ps1", "lnk", "iso",
             "img", "vhd", "msi", "jar", "cpl", "reg", "chm", "one", "xll", "docm", "xlsm", "pptm", "dotm", "xlam"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "ace", "cab"}
DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "txt", "rtf", "ppt", "pptx", "csv"}
TWO_LEVEL = {"com.sg", "gov.sg", "edu.sg", "org.sg", "co.uk", "org.uk", "ac.uk", "com.au", "co.jp", "com.cn", "co.in",
             "com.tr", "com.br", "co.za", "com.my", "co.nz"}


def org_domain(d):
    """The registrable part of a domain, by a short built-in list (not the full public suffix list)."""
    parts = d.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def aligned(a, b):
    return bool(a) and bool(b) and org_domain(a) == org_domain(b)


@dataclass
class Finding:
    check: str
    severity: str
    message: str
    evidence: str = ""
    meaning: str = ""


def lev(a, b, cap=3):
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


CONFUSE = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "$": "s", "@": "a"})


def skeleton(label):
    s = unicodedata.normalize("NFKD", label).encode("ascii", "ignore").decode().lower()
    s = s.translate(CONFUSE).replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return s


def lookalike(domain, known):
    """A known domain that `domain` imitates, or None."""
    if not domain:
        return None
    od = org_domain(domain)
    if od in known:
        return None
    name = od.split(".")[0]
    if name.startswith("xn--"):
        for k in known:
            return k if k.split(".")[0] else None
    for k in known:
        kname = k.split(".")[0]
        if len(kname) < 4:
            continue
        if skeleton(name) == skeleton(kname) and name != kname:
            return k
        if len(kname) >= 5 and lev(name, kname, 2) <= (1 if len(kname) < 8 else 2):
            return k
        if kname in name and name != kname and re.search(r"(^|-)" + re.escape(kname) + r"(-|$)", name):
            return k        # paypal-secure.com, secure-dbs.com
    sub = domain[: -len(od)].strip(".")
    for k in known:
        if k.split(".")[0] in sub.split(".") and org_domain(k) != od:
            return k        # paypal.com.account-check.net
    return None


def check(m, known_domains=None, internal_domains=()):
    known = set(BRANDS) | set(known_domains or ())
    out = []
    fd = m.from_domain
    add = lambda *a: out.append(Finding(*a))

    # --- sender identity ---
    if not m.from_addr:
        add("no sender", "medium", "The From header has no usable address.", m.headers.get("from", [""])[0][:120])
    for rt in m.reply_to:
        if fd and domain_of(rt) and not aligned(domain_of(rt), fd):
            sev = "high" if domain_of(rt) in FREEMAIL else "medium"
            add("reply-to differs", sev, f"Replies go to {rt}, not to the sender's domain {fd}.", f"Reply-To: {rt}",
                "A common trick: the mail looks like it is from one organisation, but answers go to someone else.")
    name = m.from_name or ""
    emb = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", name)
    if emb and any(e.lower() != m.from_addr for e in emb):
        add("display name spoof", "high", f"The display name shows {emb[0]} but the real address is {m.from_addr}.",
            f"From: {name} <{m.from_addr}>", "Phone mail apps often show only the name, so the fake address is what people see.")
    for k in known:
        brand = k.split(".")[0]
        if len(brand) >= 4 and re.search(r"\b" + re.escape(brand) + r"\b", name.lower()) and fd and not aligned(fd, k):
            add("brand name, other domain", "medium" if fd not in FREEMAIL else "high",
                f"The sender calls itself '{name}' but writes from {fd}, not {k}.", f"From: {name} <{m.from_addr}>",
                "Real companies send from their own domain.")
            break
    la = lookalike(fd, known | set(internal_domains))
    if la:
        add("lookalike domain", "high", f"The sender's domain {fd} imitates {la}.", f"From: {m.from_addr}",
            "Lookalike domains are registered to pass a quick glance.")
    if fd.split(".")[0].startswith("xn--") or any(p.startswith("xn--") for p in fd.split(".")):
        add("international domain", "medium", f"The sender's domain {fd} uses non-Latin letters (punycode).", f"From: {m.from_addr}",
            "Letters from other alphabets can look identical to Latin ones.")

    # --- authentication (only the receiving server's own verdict counts) ---
    spf, dkim, dmarc = m.auth.get("spf"), m.auth.get("dkim"), m.auth.get("dmarc")
    if dmarc in ("fail", "permerror"):
        add("DMARC fail", "high", f"The receiving server says DMARC failed for {fd}.", f"by {m.auth_detail.get('by', '?')}",
            "The From domain's owner says mail like this should not be trusted.")
    if spf in ("fail", "softfail"):
        add("SPF " + spf, "medium" if spf == "softfail" else "high",
            f"The sending server is not on the list of servers allowed to send for {m.auth_detail.get('smtp.mailfrom') or m.return_path or fd}.",
            f"spf={spf}", "SPF checks the envelope sender, which can differ from the From address people see.")
    if dkim in ("fail", "permerror"):
        add("DKIM fail", "medium", "A DKIM signature did not verify: the mail may have been changed on the way, or forged.", f"dkim={dkim}")
    if m.auth and dkim == "pass" and m.auth_detail.get("header.d") and fd and not aligned(m.auth_detail["header.d"], fd) and dmarc != "pass":
        add("DKIM not aligned", "low", f"The valid signature is from {m.auth_detail['header.d']}, not {fd}.", f"header.d={m.auth_detail['header.d']}",
            "Normal for mail sent through a newsletter service; worth a look for mail claiming to be from a bank or a colleague.")
    if not m.auth and m.hops:
        add("no authentication results", "low", "No server recorded SPF, DKIM or DMARC results.", "",
            "The receiving server may not check, or the headers were removed when the mail was saved.")
    if m.return_path and fd and not aligned(domain_of(m.return_path), fd) and dmarc != "pass" and dkim != "pass":
        add("envelope sender differs", "low", f"Bounces go to {domain_of(m.return_path)}, not {fd}, and nothing proves the mail is from {fd}.",
            f"Return-Path: {m.return_path}")

    # --- route ---
    for h in m.hops:
        if h.delay is not None and h.delay < -300:
            add("clock goes backwards", "medium", f"Hop {h.index} is stamped {int(-h.delay)} seconds before the hop before it.", h.raw[:160],
                "Clocks can be wrong, but a large jump can also mean a Received line was made up by the sender.")
            break
    origin = next((h for h in m.hops if h.from_ip and public_ip(h.from_ip)), None)
    if m.date and m.hops and m.hops[-1].when:
        try:
            gap = (m.hops[-1].when - m.date).total_seconds()
            if gap < -3600:
                add("date in the future", "low", f"The mail's Date is {int(-gap // 60)} minutes after it was received.", f"Date: {m.headers.get('date', [''])[0]}")
        except TypeError:
            pass
    mid = domain_of(m.message_id)
    if mid and fd and not aligned(mid, fd) and fd not in FREEMAIL and not any(aligned(mid, h.by_host) for h in m.hops if h.by_host):
        add("message id from elsewhere", "low", f"The Message-ID was made by {mid}, not {fd}.", f"Message-ID: {m.message_id[:100]}",
            "Mail services set their own IDs, so this only matters alongside other signs.")

    # --- links ---
    seen = set()
    for l in m.links:
        if not l.domain or (l.href, l.text) in seen:
            continue
        seen.add((l.href, l.text))
        if l.text_domain and not aligned(l.text_domain, l.domain):
            proven = dmarc == "pass" or (dkim == "pass" and aligned(m.auth_detail.get("header.d", ""), fd))
            if proven and aligned(l.text_domain, fd):
                add("link text lies", "low", f"A link shows {l.text_domain} but goes to {l.domain}.", f"{l.text[:80]} -> {l.href[:120]}",
                    f"The mail is proven to come from {fd} and the link names {fd}'s own site, so this is most likely a click-tracking link.")
            else:
                add("link text lies", "high", f"A link shows {l.text_domain} but goes to {l.domain}.", f"{l.text[:80]} -> {l.href[:120]}",
                    "This is the classic phishing link.")
        try:
            ipaddress.ip_address(l.domain)
            add("link to an IP address", "medium", f"A link goes straight to an IP address ({l.domain}).", l.href[:120])
        except ValueError:
            pass
        if org_domain(l.domain) in SHORTENERS:
            add("shortened link", "low", f"A link uses the shortener {l.domain}, which hides where it goes.", l.href[:120])
        la = lookalike(l.domain, known)
        if la:
            add("lookalike link", "high", f"A link goes to {l.domain}, which imitates {la}.", l.href[:120])
        if any(p.startswith("xn--") for p in l.domain.split(".")):
            add("international link", "medium", f"A link goes to {l.domain}, which uses non-Latin letters.", l.href[:120])

    # --- attachments ---
    for a in m.attachments:
        fn = a.filename.lower()
        exts = re.findall(r"\.([a-z0-9]{1,5})(?=\.|$)", fn)
        last = exts[-1] if exts else ""
        if len(exts) >= 2 and exts[-2] in DOC_EXT and last in RISKY_EXT | {"exe"}:
            add("double extension", "high", f"'{a.filename}' pretends to be a .{exts[-2]} but is a .{last}.", f"sha256 {a.sha256}")
        elif last in RISKY_EXT:
            add("risky attachment", "high" if last not in ("docm", "xlsm", "pptm", "dotm", "xlam") else "medium",
                f"'{a.filename}' is a .{last} file, a type that can run code when opened.", f"sha256 {a.sha256}")
        elif last in ARCHIVE_EXT:
            add("archive attachment", "low", f"'{a.filename}' is an archive; what is inside was not checked.", f"sha256 {a.sha256}")
        if a.magic in ("Windows program", "Linux program") and last not in ("exe", "dll", "scr", "com", "elf", "bin", "msi"):
            add("hidden program", "high", f"'{a.filename or 'an unnamed part'}' is really a {a.magic}.", f"sha256 {a.sha256}")
        office = {"docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "jar", "apk"}
        expected = {"pdf": "PDF", "png": "PNG", "jpg": "JPEG", "jpeg": "JPEG", "gif": "GIF", "zip": "ZIP (or Office file)"}
        if last in expected and a.magic and a.magic != expected[last] and not (last == "zip" and a.magic.startswith("ZIP")):
            add("type mismatch", "medium", f"'{a.filename}' says .{last} but its contents are {a.magic or 'something else'}.", f"sha256 {a.sha256}")
        for inner in a.inside:
            iext = inner.lower().rsplit(".", 1)[-1] if "." in inner else ""
            if iext in RISKY_EXT:
                add("risky file in archive", "high", f"'{a.filename}' contains '{inner}', a type that can run code.", f"sha256 {a.sha256}")
                break
        if a.encrypted:
            add("password-protected archive", "high" if re.search(r"(?i)pass(word|code)|pwd", m.text) else "medium", f"'{a.filename}' is password-protected, so mail scanners cannot look inside.", f"sha256 {a.sha256}",
                "Attackers do this on purpose and put the password in the mail.")
    out.sort(key=lambda f: SEV[f.severity])
    return out, origin


def score(findings):
    """0-100. High findings count most. A summary for sorting, not a verdict."""
    w = {"high": 35, "medium": 15, "low": 5}
    return min(100, sum(w[f.severity] for f in {(f.check, f.severity): f for f in findings}.values()))
