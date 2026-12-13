"""Turn findings into a report: text, Markdown, JSON or HTML."""
import html
import json

from . import checks

# MITRE ATT&CK techniques each check points to (a guide, not a verdict)
ATTACK = {
    "lookalike domain": "T1566 Phishing / T1583.001 Domains", "lookalike link": "T1566.002 Spearphishing Link",
    "link text lies": "T1566.002 Spearphishing Link", "link to an IP address": "T1566.002 Spearphishing Link",
    "shortened link": "T1566.002 Spearphishing Link", "international link": "T1566.002 Spearphishing Link",
    "display name spoof": "T1656 Impersonation", "brand name, other domain": "T1656 Impersonation",
    "reply-to differs": "T1656 Impersonation (business email compromise)", "international domain": "T1583.001 Domains",
    "double extension": "T1036.007 Double File Extension", "risky attachment": "T1566.001 Spearphishing Attachment",
    "hidden program": "T1036 Masquerading", "type mismatch": "T1036.008 Masquerade File Type",
    "risky file in archive": "T1566.001 Spearphishing Attachment", "password-protected archive": "T1027.013 Encrypted/Encoded File",
    "DMARC fail": "T1566 Phishing (spoofed sender)", "SPF fail": "T1566 Phishing (spoofed sender)",
}
NEXT = {
    "high": "Do not click or open anything. Report it to IT or forward it to your organisation's phishing address.",
    "medium": "Check with the sender another way (phone, a new message) before acting on it.",
    "low": "Probably fine on its own; it only matters next to other signs.",
}


def verdict(findings):
    if any(f.severity == "high" for f in findings):
        return "suspicious", NEXT["high"]
    if any(f.severity == "medium" for f in findings):
        return "check first", NEXT["medium"]
    return "no strong signs", "Nothing stood out. That is not a promise the mail is safe."


def as_dict(m, findings, origin):
    v, nxt = verdict(findings)
    return {
        "file": m.path, "subject": m.subject, "from": f"{m.from_name} <{m.from_addr}>".strip(),
        "reply_to": m.reply_to, "return_path": m.return_path, "date": m.date.isoformat() if m.date else None,
        "verdict": v, "next_step": nxt, "score": checks.score(findings),
        "authentication": m.auth, "auth_by": m.auth_detail.get("by", ""),
        "origin": {"ip": origin.from_ip, "host": origin.from_host, "hop": origin.index} if origin else None,
        "route": [{"hop": h.index, "from": h.from_host, "ip": h.from_ip, "by": h.by_host,
                   "time": h.when.isoformat() if h.when else None, "delay_s": h.delay} for h in m.hops],
        "links": [{"shows": l.text[:120], "goes_to": l.domain, "href": l.href[:300]} for l in m.links[:100]],
        "attachments": [{"name": a.filename, "type": a.magic or a.content_type, "size": a.size, "sha256": a.sha256,
                         "inside": a.inside[:50], "password": a.encrypted} for a in m.attachments],
        "findings": [{"check": f.check, "severity": f.severity, "message": f.message, "evidence": f.evidence,
                      "meaning": f.meaning, "attack": ATTACK.get(f.check, "")} for f in findings],
        "parser_notes": m.defects[:10],
    }


def text(m, findings, origin):
    d = as_dict(m, findings, origin)
    out = [f"Mail-Trace: {d['file']}", f"  Subject : {d['subject']}", f"  From    : {d['from']}"]
    if d["reply_to"]:
        out.append(f"  Reply-To: {', '.join(d['reply_to'])}")
    out.append(f"  Verdict : {d['verdict'].upper()} (score {d['score']}/100)")
    out.append(f"  Next    : {d['next_step']}")
    a = d["authentication"]
    out.append("  Checks  : " + (", ".join(f"{k}={a[k]}" for k in ("spf", "dkim", "dmarc") if k in a) or "none recorded"))
    if d["origin"]:
        out.append(f"  Started : {d['origin']['ip']} ({d['origin']['host'] or 'no name'}), hop {d['origin']['hop']} of {len(d['route'])}")
    out.append("")
    for f in d["findings"]:
        out.append(f"  [{f['severity'].upper():6}] {f['check']}: {f['message']}")
        if f["evidence"]:
            out.append(f"           evidence: {f['evidence']}")
        if f["meaning"]:
            out.append(f"           why it matters: {f['meaning']}")
    if not d["findings"]:
        out.append("  No findings.")
    if d["route"]:
        out += ["", "  Route (1 = closest to the sender):"]
        for h in d["route"]:
            dl = "" if h["delay_s"] is None else f"  +{h['delay_s']:.0f}s"
            out.append(f"    {h['hop']}. {h['from'] or '?'} [{h['ip'] or '?'}] -> {h['by'] or '?'}{dl}")
    return "\n".join(out) + "\n"


def markdown(m, findings, origin):
    d = as_dict(m, findings, origin)
    e = lambda s: str(s).replace("|", "\\|")
    out = [f"# Mail-Trace report", "", f"**{e(d['subject'])}** from `{e(d['from'])}`", "",
           f"**Verdict: {d['verdict']}** (score {d['score']}/100). {d['next_step']}", ""]
    if d["findings"]:
        out += ["| Severity | Check | What | ATT&CK |", "|---|---|---|---|"]
        out += [f"| {f['severity']} | {e(f['check'])} | {e(f['message'])} | {e(f['attack'])} |" for f in d["findings"]]
    else:
        out.append("No findings.")
    if d["route"]:
        out += ["", "## Route", "", "| Hop | From | IP | By | Delay |", "|---|---|---|---|---|"]
        out += [f"| {h['hop']} | {e(h['from'])} | {h['ip']} | {e(h['by'])} | {'' if h['delay_s'] is None else int(h['delay_s'])} |" for h in d["route"]]
    if d["attachments"]:
        out += ["", "## Attachments", "", "| Name | Type | SHA-256 |", "|---|---|---|"]
        out += [f"| {e(a['name'])} | {e(a['type'])} | `{a['sha256'][:16]}…` |" for a in d["attachments"]]
    return "\n".join(out) + "\n"


def as_json(m, findings, origin):
    return json.dumps(as_dict(m, findings, origin), indent=2, default=str) + "\n"


CSS = """:root{--bg:#060b1f;--bg2:#0b1330;--line:#27387a;--blue2:#8aa0ff;--y:#fdc500;--tx:#e8edff;--mu:#b6c2ef;--red:#ff6b6b}
body{margin:0;background:var(--bg);color:var(--tx);font:15px/1.55 Manrope,system-ui,sans-serif}
main{max-width:1000px;margin:0 auto;padding:28px 20px}
.term{background:var(--bg2);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:0 0 22px}
h1{font:700 26px ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--y);margin:0 0 6px}
h2{font:600 17px ui-monospace,Menlo,monospace;color:var(--blue2);margin:26px 0 10px}h2:before{content:"$ ";color:var(--y)}
.mu{color:var(--mu)}code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
.v{font:700 20px ui-monospace,Menlo,monospace}.v-suspicious{color:var(--red)}.v-check{color:var(--y)}.v-no{color:#7ee2a8}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
th{color:var(--mu);font-weight:600}.sev-high{color:var(--red);font-weight:700}.sev-medium{color:var(--y)}.sev-low{color:var(--mu)}"""


def html_report(m, findings, origin):
    d = as_dict(m, findings, origin)
    e = html.escape
    vc = {"suspicious": "suspicious", "check first": "check", "no strong signs": "no"}[d["verdict"]]
    rows = "".join(f"<tr><td class='sev-{f['severity']}'>{f['severity']}</td><td><b>{e(f['check'])}</b><br><span class='mu'>{e(f['attack'])}</span></td>"
                   f"<td>{e(f['message'])}{'<br><span class=mu>' + e(f['meaning']) + '</span>' if f['meaning'] else ''}"
                   f"{'<br><code>' + e(f['evidence']) + '</code>' if f['evidence'] else ''}</td></tr>" for f in d["findings"])
    route = "".join(f"<tr><td>{h['hop']}</td><td class='mono'>{e(h['from'] or '?')}</td><td class='mono'>{e(h['ip'] or '?')}</td>"
                    f"<td class='mono'>{e(h['by'] or '?')}</td><td>{'' if h['delay_s'] is None else int(h['delay_s'])}</td></tr>" for h in d["route"])
    links = "".join(f"<tr><td>{e(l['shows'])}</td><td class='mono'>{e(l['goes_to'])}</td></tr>" for l in d["links"][:30])
    atts = "".join(f"<tr><td class='mono'>{e(a['name'])}</td><td>{e(a['type'])}</td><td class='mono'>{a['sha256']}</td></tr>" for a in d["attachments"])
    auth = ", ".join(f"{k}={v}" for k, v in d["authentication"].items()) or "none recorded"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="Mail-Trace report: findings and next steps."><link rel="icon" href="data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2032%2032%27%3E%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%277%27%20fill%3D%27%23060b1f%27%2F%3E%3Ctext%20x%3D%2716%27%20y%3D%2721.5%27%20font-family%3D%27monospace%27%20font-size%3D%2715%27%20font-weight%3D%27700%27%20text-anchor%3D%27middle%27%20fill%3D%27%23fdc500%27%3EMT%3C%2Ftext%3E%3C%2Fsvg%3E"><title>Mail-Trace report</title><style>{CSS}@media(max-width:700px){{body{{margin:12px!important;padding:8px!important}}table{{display:block;overflow-x:auto;max-width:100%}}pre{{white-space:pre-wrap}}}}</style></head><body><main>
<div class="term"><h1>mail-trace report</h1><div class="mu">{e(d['subject'])}</div><div class="mono mu">{e(d['from'])}</div></div>
<div class="term"><div class="v v-{vc}">{e(d['verdict'])} &middot; {d['score']}/100</div><div>{e(d['next_step'])}</div>
<div class="mu mono">{e(auth)}</div></div>
<h2>findings</h2>{'<table><tr><th>Severity</th><th>Check</th><th>What it means</th></tr>' + rows + '</table>' if rows else '<p class="mu">No findings.</p>'}
{'<h2>route</h2><p class="mu">Hop 1 is closest to the sender. Only the hops added by your own servers can be trusted; earlier lines can be made up.</p><table><tr><th>Hop</th><th>From</th><th>IP</th><th>By</th><th>Delay (s)</th></tr>' + route + '</table>' if route else ''}
{'<h2>links</h2><table><tr><th>Shows</th><th>Goes to</th></tr>' + links + '</table>' if links else ''}
{'<h2>attachments</h2><p class="mu">Listed and hashed, never opened or run.</p><table><tr><th>Name</th><th>Really is</th><th>SHA-256</th></tr>' + atts + '</table>' if atts else ''}
<p class="mu">Made by Mail-Trace. Findings are leads to check, not proof.</p></main></body></html>"""
