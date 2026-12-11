# Mail-Trace report

**Update** from `Payroll <hr@payroll-c7a2.example>`

**Verdict: suspicious** (score 40/100). Do not click or open anything. Report it to IT or forward it to your organisation's phishing address.

| Severity | Check | What | ATT&CK |
|---|---|---|---|
| high | password-protected archive | 'payslip.zip' is password-protected, so mail scanners cannot look inside. | T1027.013 Encrypted/Encoded File |
| low | archive attachment | 'payslip.zip' is an archive; what is inside was not checked. |  |

## Route

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | mail.payroll.example | 203.0.113.41 | mx.acme-school.example |  |

## Attachments

| Name | Type | SHA-256 |
|---|---|---|
| payslip.zip | ZIP (or Office file) | `2076f8d020d09565…` |
