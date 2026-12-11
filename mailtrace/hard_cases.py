"""Phishing written to get past the checks, and harmless mail that looks odd.
Shows where Mail-Trace stops working. All domains are .example."""
from email.message import EmailMessage

from . import checks, parse, simulate

ORG = simulate.ORG


def mail(frm, auth, html=None, reply_to=None, att=None, text="Hello", ret=None):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = f"mei.tan@{ORG}"
    m["Subject"] = "Test"
    m["Received"] = f"from mail.sender.example (mail.sender.example [198.51.100.20]) by mx.{ORG} with ESMTPS id 1; Mon, 2 Nov 2026 10:00:00 +0800"
    m["Authentication-Results"] = f"mx.{ORG}; " + auth
    m["Date"] = "Mon, 2 Nov 2026 09:59:50 +0800"
    if reply_to:
        m["Reply-To"] = reply_to
    if ret:
        m["Return-Path"] = ret
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    if att:
        m.add_attachment(att[1], maintype="application", subtype="octet-stream", filename=att[0])
    return m.as_bytes()


EVASIONS = [
    ("Brand plus a word: harbourbank-co.example", mail('"Harbour Bank" <alerts@harbourbank-co.example>', "spf=pass; dkim=pass header.d=harbourbank-co.example; dmarc=pass",
      '<a href="https://harbourbank-co.example/login">Sign in</a>')),
    ("Real colleague's hacked account", mail(f'"Ben Lim" <ben.lim@{ORG}>', f"spf=pass; dkim=pass header.d={ORG}; dmarc=pass",
      '<a href="https://files-share.example/d/123">Open the shared document</a>')),
    ("Phishing page on a real file-sharing site", mail('"Cloud Suite" <share@cloudsuite.example>', "spf=pass; dkim=pass header.d=cloudsuite.example; dmarc=pass",
      '<a href="https://cloudsuite.example/s/abc">View document</a>')),
    ("HTML attachment that builds a fake login page", mail('"Accounts" <ap@vendor-billing.example>', "spf=pass; dkim=pass header.d=vendor-billing.example; dmarc=pass",
      att=("remittance.html", b"<html><body>harmless practice file</body></html>"))),
    ("Link hidden in a QR code picture", mail('"IT Desk" <it@helpdesk-portal.example>', "spf=pass; dkim=pass header.d=helpdesk-portal.example; dmarc=pass",
      att=("scan-me.png", b"\x89PNG\r\n\x1a\n" + bytes(64)), text="Scan the QR code to keep your mailbox.")),
    ("Brand name only in the subject and body", mail('"Support Team" <help@acct-review.example>', "spf=pass; dkim=pass header.d=acct-review.example; dmarc=pass",
      '<a href="https://acct-review.example/hb">Harbourbank account review</a>')),
]
HARMLESS = [
    ("Mailing list that rewrites the mail (DMARC fails)", mail('"Ravi Kumar" <ravi@partner-school.example>', "spf=pass smtp.mailfrom=list.example; dkim=fail; dmarc=fail header.from=partner-school.example",
      ret="<list-bounces@list.example>")),
    ("Forwarded mail (SPF fails)", mail('"Aisha" <aisha@friend.example>', "spf=fail smtp.mailfrom=friend.example; dkim=pass header.d=friend.example; dmarc=pass")),
    ("Vendor whose help desk uses another domain", mail('"Parcel Go" <noreply@parcelgo.example>', "spf=pass; dkim=pass header.d=parcelgo.example; dmarc=pass",
      reply_to="support@parcelgo-help.example")),
    ("Newsletter with a short link", mail('"Paylink" <news@paylink.example>', "spf=pass; dkim=pass header.d=paylink.example; dmarc=pass",
      '<a href="https://bit.ly/3abcde">Read more</a>')),
    ("Invoice sent as an Excel file with macros, from a real supplier", mail('"Supplier" <accounts@supplier.example>', "spf=pass; dkim=pass header.d=supplier.example; dmarc=pass",
      att=("price-list.xlsm", b"PK\x03\x04harmless"))),
]


def run():
    rows = []
    for name, raw in EVASIONS:
        fs, _ = checks.check(parse.parse_bytes(raw), known_domains=simulate.BRANDS, internal_domains=[ORG])
        hi = [f.check for f in fs if f.severity == "high"]
        rows.append(("evasion", name, "caught: " + ", ".join(hi) if hi else "missed"))
    for name, raw in HARMLESS:
        fs, _ = checks.check(parse.parse_bytes(raw), known_domains=simulate.BRANDS, internal_domains=[ORG])
        hi = [f.check for f in fs if f.severity in ("high", "medium")]
        rows.append(("harmless", name, "flagged: " + ", ".join(sorted(set(hi))) if hi else "quiet"))
    return rows


if __name__ == "__main__":
    for r in run():
        print(" | ".join(r))
