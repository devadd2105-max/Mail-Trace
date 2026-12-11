"""Labelled practice emails. Every domain ends in .example and every address in
headers is private or from the documentation ranges (RFC 5737). Attachments are
plain text dressed up with misleading names; none contains code."""
import io
import random
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid

ORG = "acme-school.example"
BRANDS = ["harbourbank.example", "parcelgo.example", "cloudsuite.example", "paylink.example"]
LOOKALIKES = {"harbourbank.example": ["harb0urbank.example", "harbourbank-secure.example", "harbourbnak.example"],
              "parcelgo.example": ["parceIgo.example", "parcelgo-delivery.example", "parcel-go.example"],
              "cloudsuite.example": ["xn--cloudsuit-o0h.example", "c1oudsuite.example", "cloudsuite-login.example"],
              "paylink.example": ["paylinc.example", "pay-link.example", "paylink-verify.example"]}
ESP = "mailer-esp.example"
FREEMAIL = "freemail.example"     # stands in for a free-mail service, so no real address is ever made up
PEOPLE = ["mei.tan", "ravi.kumar", "aisha.rahman", "ben.lim", "chloe.ng", "farid.ali"]
SENDER_IPS = ["198.51.100.%d" % i for i in range(10, 60)]
BAD_IPS = ["203.0.113.%d" % i for i in range(10, 90)]


def _received(rng, when, hops):
    lines, t = [], when
    for i, (frm, ip, by) in enumerate(hops):
        t = t + timedelta(seconds=rng.randint(0, 20))
        lines.append(f"from {frm} ({frm} [{ip}]) by {by} with ESMTPS id {rng.getrandbits(40):x}; {format_datetime(t)}")
    return list(reversed(lines)), t


def build(rng, kind):
    """Returns (EmailMessage, label, expected_checks)."""
    m = EmailMessage()
    when = datetime(2026, 11, 1, tzinfo=timezone(timedelta(hours=8))) + timedelta(minutes=rng.randint(0, 40000))
    rcpt = f"{rng.choice(PEOPLE)}@{ORG}"
    auth = None
    expect = []
    links_html = ""
    body = "Hello,\n\nPlease see below.\n\nThanks"
    att = None

    def mx_auth(spf, dkim, dmarc, d, mfrom, frm):
        return f"mx.{ORG}; spf={spf} smtp.mailfrom={mfrom}; dkim={dkim} header.d={d}; dmarc={dmarc} header.from={frm}"

    if kind == "colleague":
        who = rng.choice(PEOPLE)
        frm, name, ip = f"{who}@{ORG}", who.replace(".", " ").title(), "10.1.2.%d" % rng.randint(2, 200)
        auth = mx_auth("pass", "pass", "pass", ORG, frm, ORG)
        hops = [(f"pc{rng.randint(1, 90)}.{ORG}", ip, f"mail.{ORG}")]
        label = "benign"
    elif kind == "newsletter":
        brand = rng.choice(BRANDS)
        frm, name, ip = f"news@{brand}", brand.split(".")[0].title(), rng.choice(SENDER_IPS)
        auth = mx_auth("pass", "pass", "pass", brand, f"bounce-{rng.getrandbits(24):x}@{ESP}", brand)
        m["Return-Path"] = f"<bounce-{rng.getrandbits(24):x}@{ESP}>"
        hops = [(f"out{rng.randint(1, 9)}.{ESP}", ip, f"mx.{ORG}")]
        track = f"https://click.{ESP}/c/{rng.getrandbits(48):x}"
        if rng.random() < 0.2:          # tracked link whose text is the brand's address: a known false-positive source
            links_html = f'<p><a href="{track}">www.{brand}</a></p>'
            expect.append("link text lies (tracked newsletter link)")
        else:
            links_html = f'<p><a href="{track}">Read this month\'s update</a></p>'
        label = "benign"
    elif kind == "bank_notice":
        brand = BRANDS[0]
        frm, name, ip = f"alerts@{brand}", "Harbourbank", rng.choice(SENDER_IPS)
        auth = mx_auth("pass", "pass", "pass", brand, frm, brand)
        hops = [(f"mta.{brand}", ip, f"mx.{ORG}")]
        links_html = f'<p>Log in at <a href="https://www.{brand}/login">www.{brand}</a></p>'
        label = "benign"
    elif kind == "lookalike":
        brand = rng.choice(BRANDS)
        fake = rng.choice(LOOKALIKES[brand])
        frm, name, ip = f"security@{fake}", brand.split(".")[0].title(), rng.choice(BAD_IPS)
        auth = mx_auth("pass", "none", "none", "", frm, fake)
        hops = [(f"mail.{fake}", ip, f"mx.{ORG}")]
        links_html = f'<p>Verify your account: <a href="https://{fake}/verify">Verify now</a></p>'
        label, expect = "malicious", ["lookalike domain"]
    elif kind == "display_spoof":
        brand = rng.choice(BRANDS)
        frm, name, ip = f"noreply{rng.randint(1, 99)}@{FREEMAIL}", f"support@{brand}", rng.choice(BAD_IPS)
        auth = mx_auth("pass", "pass", "none", FREEMAIL, frm, FREEMAIL)
        hops = [("mail-sor-f41.google.example", ip, f"mx.{ORG}")]
        label, expect = "malicious", ["display name spoof"]
    elif kind == "bec_reply_to":
        boss = rng.choice(PEOPLE)
        frm, name, ip = f"{boss}@{ORG}", boss.replace(".", " ").title(), rng.choice(BAD_IPS)
        m["Reply-To"] = f"{boss.replace('.', '')}{rng.randint(10, 99)}@{FREEMAIL}"
        auth = mx_auth("fail", "none", "fail", "", frm, ORG)
        hops = [(f"vps{rng.randint(1, 900)}.hosting.example", ip, f"mx.{ORG}")]
        body = "Are you at your desk? I need a quick favour, reply to me here."
        label, expect = "malicious", ["reply-to differs", "DMARC fail"]
    elif kind == "link_lies":
        brand = rng.choice(BRANDS)
        frm, name, ip = f"service@{brand}", brand.split(".")[0].title(), rng.choice(BAD_IPS)
        auth = mx_auth("softfail", "none", "fail", "", frm, brand)
        hops = [(f"host{rng.randint(1, 99)}.cheapvps.example", ip, f"mx.{ORG}")]
        evil = f"login-{rng.getrandbits(20):x}.webhost.example"
        links_html = f'<p>Sign in at <a href="https://{evil}/{brand}">https://www.{brand}/account</a></p>'
        label, expect = "malicious", ["link text lies", "DMARC fail"]
    elif kind == "double_ext":
        frm, name, ip = f"billing@invoices-{rng.getrandbits(16):x}.example", "Accounts", rng.choice(BAD_IPS)
        auth = mx_auth("pass", "none", "none", "", frm, "invoices.example")
        hops = [(f"mx.invoices.example", ip, f"mx.{ORG}")]
        att = (f"invoice_{rng.randint(1000, 9999)}.pdf.exe", b"This is a harmless practice file. It is not a program.\n")
        label, expect = "malicious", ["double extension"]
    elif kind == "zip_script":
        frm, name, ip = f"orders@supplier-{rng.getrandbits(16):x}.example", "Purchasing", rng.choice(BAD_IPS)
        auth = mx_auth("none", "none", "none", "", frm, "supplier.example")
        hops = [("mail.supplier.example", ip, f"mx.{ORG}")]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr(f"order_{rng.randint(100, 999)}.js", "// harmless practice file: no code runs here\n")
        att = ("order.zip", buf.getvalue())
        label, expect = "malicious", ["risky file in archive"]
    elif kind == "locked_zip":
        frm, name, ip = f"hr@payroll-{rng.getrandbits(16):x}.example", "Payroll", rng.choice(BAD_IPS)
        auth = mx_auth("pass", "none", "none", "", frm, "payroll.example")
        hops = [("mail.payroll.example", ip, f"mx.{ORG}")]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("payslip.txt", "harmless practice file\n")
        raw = bytearray(buf.getvalue())
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):     # set the "encrypted" flag; the content is still plain text
            i = raw.find(sig)
            raw[i + off] |= 1
        att = ("payslip.zip", bytes(raw))
        body = "Your payslip is attached. Password: 2026"
        label, expect = "malicious", ["password-protected archive"]
    else:
        raise ValueError(kind)
    m["From"] = f'"{name}" <{frm}>'
    m["To"] = rcpt
    m["Subject"] = rng.choice(["Update", "Action needed", "Your account", "Invoice", "Quick question", "Monthly news"])
    rec, last = _received(rng, when, hops)
    for r in rec:
        m["Received"] = r
    if auth:
        m["Authentication-Results"] = auth
    if "Return-Path" not in m:
        m["Return-Path"] = f"<{frm}>"
    m["Date"] = format_datetime(when)
    m["Message-ID"] = make_msgid(domain=frm.split("@")[1])
    m.set_content(body)
    if links_html:
        m.add_alternative(f"<html><body><p>{body}</p>{links_html}</body></html>", subtype="html")
    if att:
        m.add_attachment(att[1], maintype="application", subtype="octet-stream", filename=att[0])
    return m, label, expect


KINDS_BENIGN = ["colleague", "newsletter", "bank_notice"]
KINDS_BAD = ["lookalike", "display_spoof", "bec_reply_to", "link_lies", "double_ext", "zip_script", "locked_zip"]


def batch(seed, n=60):
    rng = random.Random(seed)
    out = []
    for i in range(n):
        kind = rng.choice(KINDS_BENIGN * 2 + KINDS_BAD)
        msg, label, expect = build(rng, kind)
        out.append((f"{seed}-{i:03d}-{kind}.eml", msg.as_bytes(), label, kind, expect))
    return out
