"""Score Mail-Trace on labelled practice emails.

A mail is "flagged" when it has at least one high finding. Seeds 1-5 were used while
writing the checks; seeds 101-120 are held out."""
import json

from . import checks, parse, simulate

DEV = range(1, 6)
HELD_OUT = range(101, 121)


def run(seeds):
    rows = {"malicious": [0, 0], "benign": [0, 0]}
    by_kind, expected_hits, expected_total, fa = {}, 0, 0, []
    for s in seeds:
        for name, raw, label, kind, expect in simulate.batch(s):
            m = parse.parse_bytes(raw, name)
            fs, _ = checks.check(m, known_domains=simulate.BRANDS, internal_domains=[simulate.ORG])
            flagged = any(f.severity == "high" for f in fs)
            rows[label][0] += 1
            rows[label][1] += flagged
            k = by_kind.setdefault(kind, [0, 0])
            k[0] += 1
            k[1] += flagged
            names = {f.check for f in fs}
            for e in expect:
                if "(" in e:
                    continue
                expected_total += 1
                expected_hits += e in names
            if label == "benign" and flagged:
                fa.append((kind, sorted(n for n in names)))
    return {"malicious": {"emails": rows["malicious"][0], "flagged": rows["malicious"][1]},
            "benign": {"emails": rows["benign"][0], "flagged": rows["benign"][1]},
            "expected_checks_fired": f"{expected_hits}/{expected_total}",
            "flagged_by_kind": {k: f"{v[1]}/{v[0]}" for k, v in sorted(by_kind.items())},
            "benign_flag_reasons": sorted({str(x) for x in fa})[:10]}


if __name__ == "__main__":
    import sys
    print(json.dumps(run(DEV if (sys.argv[1:] or ["dev"])[0] == "dev" else HELD_OUT), indent=1))
