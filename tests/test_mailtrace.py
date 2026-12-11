import json
import os
import tempfile
import unittest

from mailtrace import __main__ as cli, checks, evaluate, hard_cases, parse, report, simulate

ORG = simulate.ORG


def scan(raw):
    m = parse.parse_bytes(raw)
    fs, origin = checks.check(m, known_domains=simulate.BRANDS, internal_domains=[ORG])
    return m, fs, origin


def names(fs, sev=None):
    return {f.check for f in fs if sev is None or f.severity == sev}


class Checks(unittest.TestCase):
    def test_lookalikes(self):
        for fake in ["harb0urbank.example", "harbourbank-secure.example", "parceIgo.example", "xn--cloudsuit-o0h.example"]:
            self.assertTrue(checks.lookalike(fake, set(simulate.BRANDS)), fake)
        for real in ["harbourbank.example", "news.harbourbank.example", "weather.example"]:
            self.assertFalse(checks.lookalike(real, set(simulate.BRANDS)), real)

    def test_org_domain(self):
        self.assertEqual(checks.org_domain("mail.dbs.com.sg"), "dbs.com.sg")
        self.assertEqual(checks.org_domain("a.b.example"), "b.example")

    def test_display_name_spoof(self):
        raw = hard_cases.mail('"ceo@acme-school.example" <boss@freemail-x.example>', "spf=pass; dkim=pass; dmarc=pass")
        _, fs, _ = scan(raw)
        self.assertIn("display name spoof", names(fs, "high"))

    def test_link_text_lies_and_tracking(self):
        bad = hard_cases.mail('"x" <a@shop.example>', "spf=pass; dmarc=none",
                              '<a href="https://evil.example/x">https://harbourbank.example/login</a>')
        self.assertIn("link text lies", names(scan(bad)[1], "high"))
        tracked = hard_cases.mail('"News" <news@paylink.example>', "spf=pass; dkim=pass header.d=paylink.example; dmarc=pass",
                                  '<a href="https://click.mailer-esp.example/t/1">https://paylink.example/offers</a>')
        self.assertNotIn("link text lies", names(scan(tracked)[1], "high"))

    def test_attachments(self):
        _, fs, _ = scan(hard_cases.mail('"a" <a@b.example>', "spf=pass", att=("invoice.pdf.exe", b"MZ" + bytes(60))))
        self.assertIn("double extension", names(fs, "high"))
        _, fs, _ = scan(hard_cases.mail('"a" <a@b.example>', "spf=pass", att=("scan.pdf", b"PK\x03\x04" + bytes(30))))
        self.assertIn("type mismatch", names(fs))

    def test_sender_cannot_fake_auth_results(self):
        # the receiving server adds its verdict on top; a line the sender wrote sits lower down and is ignored
        raw = hard_cases.mail('"Bank" <x@harbourbank.example>', "spf=fail; dkim=none; dmarc=fail")
        raw = raw.replace(b"Date:", b"Authentication-Results: fake.example; spf=pass; dmarc=pass\nDate:", 1)
        m = parse.parse_bytes(raw)
        self.assertEqual(m.auth.get("dmarc"), "fail")


class Practice(unittest.TestCase):
    def test_dev_scores(self):
        r = evaluate.run(evaluate.DEV)
        self.assertEqual(r["malicious"]["flagged"], r["malicious"]["emails"])
        self.assertEqual(r["benign"]["flagged"], 0)

    def test_reports_render(self):
        for name, raw, *_ in simulate.batch(9, 8):
            m, fs, o = scan(raw)
            for fn in (report.text, report.markdown, report.html_report):
                self.assertTrue(fn(m, fs, o))
            json.loads(report.as_json(m, fs, o))

    def test_garbage_does_not_crash(self):
        for raw in [b"", b"\x00\xff" * 100, b"From: <>\n\n", b"Received: from ; nonsense\nContent-Type: multipart/mixed; boundary=x\n\n--x\n"]:
            scan(raw)

    def test_cli_simulate_and_scan(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(cli.main(["simulate", d, "--seed", "4", "-n", "5"]), 0)
            self.assertTrue(os.path.exists(os.path.join(d, "answers.json")))
            out = os.path.join(d, "r.html")
            first = sorted(f for f in os.listdir(d) if f.endswith(".eml"))[0]
            self.assertEqual(cli.main(["scan", os.path.join(d, first), "--format", "html", "-o", out]), 0)
            with open(out) as fh:
                self.assertIn("mail-trace report", fh.read())


if __name__ == "__main__":
    unittest.main()
