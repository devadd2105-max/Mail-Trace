# Mail-Trace report

**Update** from `Harbourbank <service@harbourbank.example>`

**Verdict: suspicious** (score 85/100). Do not click or open anything. Report it to IT or forward it to your organisation's phishing address.

| Severity | Check | What | ATT&CK |
|---|---|---|---|
| high | DMARC fail | The receiving server says DMARC failed for harbourbank.example. | T1566 Phishing (spoofed sender) |
| high | link text lies | A link shows www.harbourbank.example but goes to login-658cd.webhost.example. | T1566.002 Spearphishing Link |
| medium | SPF softfail | The sending server is not on the list of servers allowed to send for service@harbourbank.example. |  |

## Route

| Hop | From | IP | By | Delay |
|---|---|---|---|---|
| 1 | host75.cheapvps.example | 203.0.113.83 | mx.acme-school.example |  |
