"""Read one email (.eml) into the facts an investigator needs.

Uses Python's own email package. Nothing here opens a link or runs an attachment:
links are only read as text, and attachments are only hashed and measured.
"""
import email
import hashlib
import html.parser
import ipaddress
import io
import re
import zipfile
from dataclasses import dataclass, field
from email import policy
from email.utils import getaddresses, parseaddr, parsedate_to_datetime

MAX_PART = 25_000_000

IP_RE = re.compile(r"\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})\]?")
URL_RE = re.compile(r"""\b(?:https?://|www\.)[^\s<>"')\]]+""", re.I)


def domain_of(addr):
    addr = (addr or "").strip().strip("<>").lower()
    return addr.rsplit("@", 1)[1].rstrip(".>") if "@" in addr else ""


def public_ip(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return ip if ip.is_global else None


@dataclass
class Hop:
    index: int            # 1 = closest to the sender
    raw: str
    from_host: str = ""
    from_ip: str = ""
    by_host: str = ""
    with_proto: str = ""
    when: object = None   # datetime or None
    delay: float = None   # seconds since the previous hop


@dataclass
class Link:
    href: str
    text: str
    domain: str
    text_domain: str = ""


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    magic: str
    inside: list = field(default_factory=list)      # file names inside a ZIP (never extracted)
    encrypted: bool = False


def zip_names(payload):
    """List the names in a ZIP without extracting anything."""
    try:
        with zipfile.ZipFile(io.BytesIO(payload)) as z:
            infos = z.infolist()[:500]
            return [i.filename for i in infos], any(i.flag_bits & 1 for i in infos)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, OSError, EOFError, NotImplementedError, KeyError):
        return [], False


@dataclass
class Mail:
    path: str
    headers: dict = field(default_factory=dict)        # lower-case name -> list of values
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: list = field(default_factory=list)
    return_path: str = ""
    sender: str = ""
    to: list = field(default_factory=list)
    message_id: str = ""
    date: object = None
    hops: list = field(default_factory=list)
    auth: dict = field(default_factory=dict)            # spf/dkim/dmarc -> result
    auth_detail: dict = field(default_factory=dict)
    dkim_domains: list = field(default_factory=list)
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)
    text: str = ""
    defects: list = field(default_factory=list)

    @property
    def from_domain(self):
        return domain_of(self.from_addr)


class _Links(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self._href, self._text, self.text = [], None, [], []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        self.text.append(data)
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), " ".join("".join(self._text).split())))
            self._href = None


def url_domain(url):
    u = url.strip()
    if u.lower().startswith("www."):
        u = "http://" + u
    m = re.match(r"(?i)^[a-z][a-z0-9+.-]*://([^/?#]+)", u)
    if not m:
        return ""
    host = m.group(1).rsplit("@", 1)[-1]          # drop user:pass@
    host = host.split(":")[0] if not host.startswith("[") else host.strip("[]").split("]")[0]
    return host.lower().rstrip(".")


def text_domain(text):
    """The domain a link's visible text claims, if the text looks like an address."""
    t = text.strip().lower()
    m = re.match(r"^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]\S*)?$", t)
    return m.group(1) if m else ""


MAGIC = [(b"MZ", "Windows program"), (b"\x7fELF", "Linux program"), (b"PK\x03\x04", "ZIP (or Office file)"),
         (b"%PDF", "PDF"), (b"\xd0\xcf\x11\xe0", "old Office file"), (b"Rar!", "RAR"), (b"7z\xbc\xaf", "7-Zip"),
         (b"\x89PNG", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF8", "GIF"), (b"{\\rtf", "RTF")]


def magic(data):
    for sig, name in MAGIC:
        if data.startswith(sig):
            return name
    if len(data) > 0x8010 and data[0x8001:0x8006] == b"CD001":
        return "disk image (ISO)"
    return ""


RECEIVED = re.compile(r"(?is)^\s*(?:from\s+(?P<from>.*?))?\s*(?:by\s+(?P<by>\S+).*?)?(?:\bwith\s+(?P<with>\S+).*?)?(?:;\s*(?P<date>[^;]*))?$")


def parse_received(raw, index):
    h = Hop(index=index, raw=" ".join(raw.split()))
    flat = h.raw
    date_part = flat.rsplit(";", 1)[1] if ";" in flat else ""
    body = flat.rsplit(";", 1)[0] if ";" in flat else flat
    m = re.search(r"(?i)\bfrom\s+(\S+)", body)
    if m:
        h.from_host = m.group(1).strip("()[]").lower()
    seg = re.split(r"(?i)\bby\b", body, maxsplit=1)[0]
    for cand in IP_RE.findall(seg):
        try:
            ipaddress.ip_address(cand)
            h.from_ip = cand
            break
        except ValueError:
            continue
    m = re.search(r"(?i)\bby\s+(\S+)", body)
    if m:
        h.by_host = m.group(1).strip("();").lower()
    m = re.search(r"(?i)\bwith\s+(\S+)", body)
    if m:
        h.with_proto = m.group(1).strip(";()").upper()
    if date_part.strip():
        try:
            h.when = parsedate_to_datetime(date_part.strip())
            if h.when.tzinfo is None:
                h.when = None
        except (TypeError, ValueError, IndexError):
            h.when = None
    return h


AUTH_RE = re.compile(r"(?i)\b(spf|dkim|dmarc|arc)\s*=\s*([a-z]+)")


def parse_auth(values):
    """Only the first (topmost) Authentication-Results header is trusted: it is the one
    added by the receiving server. Lower ones could have been written by the sender."""
    out, detail = {}, {}
    if not values:
        return out, detail
    top = " ".join(str(values[0]).split())
    for method, result in AUTH_RE.findall(top):
        out.setdefault(method.lower(), result.lower())
    for key in ("header.d", "header.i", "smtp.mailfrom", "header.from"):
        m = re.search(re.escape(key) + r"\s*=\s*([^\s;]+)", top, re.I)
        if m:
            detail[key] = m.group(1).strip("\"'").lower()
    detail["by"] = top.split(";", 1)[0].strip().lower()
    return out, detail


def _decode(part):
    try:
        return part.get_content()
    except (LookupError, ValueError, AssertionError, KeyError, UnicodeError, AttributeError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(payload)


def load(path):
    with open(path, "rb") as fh:
        return parse_bytes(fh.read(), path)


def parse_bytes(data, path="<bytes>"):
    msg = email.message_from_bytes(data, policy=policy.default)
    m = Mail(path=path)
    m.defects = [type(d).__name__ for d in msg.defects][:20]

    def get_all(name):
        try:
            return [str(v) for v in (msg.get_all(name) or [])]
        except (IndexError, ValueError, TypeError, AttributeError, LookupError) as e:
            m.defects.append(f"unreadable {name} header ({type(e).__name__})")
            raw = [v for k, v in msg.raw_items() if k.lower() == name.lower()]
            return [str(v) for v in raw]

    for k in set(k.lower() for k in msg.keys()):
        m.headers[k] = get_all(k)
    first = lambda name: (m.headers.get(name) or [""])[0]
    m.subject = " ".join(first("subject").split())
    froms = [(n, a) for n, a in getaddresses(m.headers.get("from", [])) if a]
    m.from_name, m.from_addr = froms[0] if froms else parseaddr(first("from"))
    m.from_addr = m.from_addr.lower()
    m.reply_to = [a.lower() for _, a in getaddresses(m.headers.get("reply-to", [])) if a]
    m.return_path = parseaddr(first("return-path"))[1].lower()
    m.sender = parseaddr(first("sender"))[1].lower()
    m.to = [a.lower() for _, a in getaddresses(m.headers.get("to", []) + m.headers.get("cc", [])) if a]
    m.message_id = first("message-id").strip()
    try:
        m.date = parsedate_to_datetime(first("date")) if first("date") else None
    except (TypeError, ValueError, IndexError):
        m.date = None
    rec = m.headers.get("received", [])
    m.hops = [parse_received(r, i + 1) for i, r in enumerate(reversed(rec))]
    prev = None
    for h in m.hops:
        if h.when and prev and prev.when:
            try:
                h.delay = (h.when - prev.when).total_seconds()
            except TypeError:
                h.delay = None
        if h.when:
            prev = h
    m.auth, m.auth_detail = parse_auth(m.headers.get("authentication-results", []))
    if "spf" not in m.auth and m.headers.get("received-spf"):
        m.auth["spf"] = m.headers["received-spf"][0].split()[0].lower() if m.headers["received-spf"][0].split() else ""
    for sig in m.headers.get("dkim-signature", []):
        d = re.search(r"(?i)\bd\s*=\s*([^;\s]+)", sig)
        if d:
            m.dkim_domains.append(d.group(1).lower())
    texts = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        fname = part.get_filename()
        if fname or disp == "attachment" or not ctype.startswith("text/"):
            payload = part.get_payload(decode=True) or b""
            if not isinstance(payload, bytes):
                payload = str(payload).encode("utf-8", "replace")
            payload = payload[:MAX_PART]
            att = Attachment(filename=(fname or "").strip(), content_type=ctype, size=len(payload),
                             sha256=hashlib.sha256(payload).hexdigest(), magic=magic(payload))
            if att.magic.startswith("ZIP"):
                att.inside, att.encrypted = zip_names(payload)
            m.attachments.append(att)
            continue
        body = _decode(part)
        if not isinstance(body, str):
            continue
        if ctype == "text/html":
            p = _Links()
            try:
                p.feed(body)
            except Exception:     # html.parser can raise on badly broken markup; keep what was read
                m.defects.append("HTML could not be fully read")
            for href, txt in p.links:
                m.links.append(Link(href=href, text=txt[:200], domain=url_domain(href), text_domain=text_domain(txt)))
            texts.append(" ".join(" ".join(p.text).split()))
        else:
            texts.append(body)
            for u in URL_RE.findall(body):
                m.links.append(Link(href=u, text=u, domain=url_domain(u), text_domain=url_domain(u)))
    m.text = "\n".join(texts)[:200_000]
    return m
