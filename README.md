<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Mail-Trace: Email headers, links and attachments in, an explained verdict out" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Mail-Trace/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Mail-Trace/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Mail-Trace

Mail-Trace reads a saved email (`.eml`) and explains what looks wrong with it: who it really came from, whether the receiving server's SPF, DKIM and DMARC checks passed, which servers it passed through, where each link really goes, and what each attachment really is. Every finding comes with the evidence, what it means, a MITRE ATT&CK technique and a next step. It runs on Python 3.10+ with no other packages, and it never opens a link or runs an attachment.

## What it checks

| Area | What Mail-Trace looks for |
|---|---|
| Sender | A display name that shows a different address, a brand name sent from someone else's domain, lookalike domains (`harb0urbank`, `parceIgo`, `brand-secure`, punycode), replies that go to a free-mail address |
| Authentication | DMARC, SPF and DKIM failures, a valid signature from a different domain, no results at all. Only the receiving server's own `Authentication-Results` line is trusted, because a sender can write fake ones lower down |
| Route | Every `Received` hop with its time gap, the first public IP, clocks that jump backwards (a sign of made-up hops), a Date in the future |
| Links | Link text that names one site but goes to another ([T1566.002](https://attack.mitre.org/techniques/T1566/002/)), links to bare IP addresses, shorteners, lookalike and non-Latin domains |
| Attachments | Double extensions such as `invoice.pdf.exe` ([T1036.007](https://attack.mitre.org/techniques/T1036/007/)), types that run code, a `.pdf` that is really a ZIP, programs hidden under other names, risky files inside a ZIP, password-protected archives ([T1027.013](https://attack.mitre.org/techniques/T1027/013/)). ZIPs are listed, never extracted |

Each email gets a verdict: **suspicious** (at least one high finding), **check first** (medium findings only) or **no strong signs**.

## Try it

```bash
python -m mailtrace simulate practice/ --seed 7 -n 12          # labelled practice emails + answers.json
python -m mailtrace scan practice/ --brand harbourbank.example --internal acme-school.example
python -m mailtrace scan practice/7-002-link_lies.eml          # plain-text report
python -m mailtrace scan mail.eml --format html -o report.html # report page in the terminal look
python -m mailtrace evaluate heldout
python -m mailtrace evaluate hard
python -m unittest discover -s tests
```

`--brand` adds a domain you care about (your bank, your school's suppliers) so lookalikes of it get flagged; about 20 common brands and Singapore banks and government sites are built in. `--internal` is your own organisation's domain. Sample emails are in [samples/practice/](samples/practice/) and their reports are in [reports/](reports/).

## Results

**Practice emails.** The simulator writes a school's inbox: colleagues, newsletters sent through a mailing service (some with click-tracking links), and real bank notices, mixed with seven kinds of phishing: lookalike domains, display-name spoofs, business email compromise with a free-mail reply address, lying links, double extensions, a script inside a ZIP and a password-protected ZIP. Every domain ends in `.example`.

| | Phishing emails | Flagged | Normal emails | Flagged | Expected checks fired |
|---|---|---|---|---|---|
| Seeds 1 to 5 (used while writing the checks) | 158 | 158 | 142 | 0 | 209/209 |
| Seeds 101 to 120 (held out, run once) | 623 | 623 | 577 | 0 | 795/795 |

Two rules were tuned on seeds 1 to 5: a link whose text names the sender's own site counts as low, not high, when the mail is proven to come from that sender (newsletters do this for click tracking), and a password-protected ZIP is high only when the mail mentions a password. The held-out run came after that and nothing was changed after it.

These scores are high because the simulator and the checks were written by the same person. Treat them as proof that each check works as designed, not as a real-world detection rate. The hard cases below are the more honest number.

**Public emails.** Mail-Trace was run over 70 public test emails: 47 from [CPython's email test suite](https://github.com/python/cpython/tree/main/Lib/test/test_email/data), which are built to exercise odd formats, and 23 from the [mail-parser project's tests](https://github.com/SpamScope/mail-parser/tree/develop/tests/mails), most of them real spam and malware mail.

- No crashes, 0.4 seconds for all 70.
- It caught a "PDF" that is really a ZIP, a quote request and an invoice with risky files inside a ZIP, a forged `Received` hop whose clock jumps backwards, and a Spanish bank-transfer notice whose replies go to another domain.
- It also flagged a French newsletter's tracking link as a lying link, because that newsletter is not signed. That is a false alarm.
- Most of the spam got **no strong signs**. Mail-Trace looks for impersonation and dangerous files, not for unwanted advertising.
- 5,000 deliberately damaged emails (flipped bytes, cut short, broken headers, endless line endings): no unhandled errors.

## Honest limits

`python -m mailtrace evaluate hard` runs phishing written to get past the checks and harmless mail that looks odd.

| Case | Result |
|---|---|
| Brand plus a word (`harbourbank-co.example`) | caught |
| A real colleague's hacked account sending a link | missed |
| Phishing page hosted on a real file-sharing site | missed |
| HTML attachment that builds a fake sign-in page | missed |
| Link hidden in a QR code picture | missed |
| Brand named only in the body, from a domain that passes every check | missed |
| Mailing list that rewrites the mail, so DMARC fails (harmless) | flagged |
| Forwarded mail, so SPF fails (harmless) | flagged |
| Vendor whose help desk uses another domain (harmless) | flagged |
| Newsletter with a short link (harmless) | quiet |
| Supplier's Excel file with macros (harmless) | flagged |

Mail-Trace catches the tricks that leave marks in the headers, links and attachment names. It cannot judge mail that comes from a real, correctly signed account, because nothing in the mail is wrong. Other limits:

- The registrable part of a domain comes from a short built-in list, not the full public suffix list, so some country domains are grouped wrongly.
- Only the top `Authentication-Results` line is trusted. If your mail system adds more than one, Mail-Trace reads only the newest.
- ZIPs are listed but not opened, and other archives (RAR, 7z) are not looked into at all.
- It does not look up anything online: no domain age, no reputation lists, no link following.

## Safety

Mail-Trace only reads files. It never opens links, fetches pictures, sends mail or runs attachments. Attachments are hashed (SHA-256) and their first bytes are compared with their name; ZIP contents are listed by name only. The practice emails use `.example` domains and addresses reserved for documentation (RFC 5737), and their "attachments" are plain text with misleading names.

## Layout

```
mailtrace/parse.py       headers, Received hops, Authentication-Results, links, attachments
mailtrace/checks.py      the checks and the 0 to 100 score
mailtrace/report.py      text, Markdown, JSON and HTML reports, ATT&CK mapping
mailtrace/simulate.py    labelled practice emails
mailtrace/evaluate.py    scoring
mailtrace/hard_cases.py  evasions and harmless look-alikes
```
