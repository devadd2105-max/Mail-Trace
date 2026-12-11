# Mail-Trace report

**Your account** from `Chloe Ng <chloe.ng@acme-school.example>`

**Verdict: suspicious** (score 100/100). Do not click or open anything. Report it to IT or forward it to your organisation's phishing address.

| Severity | Check | What | ATT&CK |
|---|---|---|---|
| high | reply-to differs | Replies go to chloeng91@freemail.example, not to the sender's domain acme-school.example. | T1656 Impersonation (business email compromise) |
| high | DMARC fail | The receiving server says DMARC failed for acme-school.example. | T1566 Phishing (spoofed sender) |
| high | SPF fail | The sending server is not on the list of servers allowed to send for chloe.ng@acme-school.example. | T1566 Phishing (spoofed sender) |

## Route

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | vps193.hosting.example | 203.0.113.83 | mx.acme-school.example |  |
