"""Command line: python -m mailtrace <command> ..."""
import argparse
import json
import os
import sys

from . import __version__, checks, evaluate, hard_cases, parse, report, simulate


def scan_one(path, known, internal):
    m = parse.load(path)
    fs, origin = checks.check(m, known_domains=known, internal_domains=internal)
    return m, fs, origin


def main(argv=None):
    p = argparse.ArgumentParser(prog="mailtrace", description="Explain what looks wrong in an email, from its headers, links and attachments.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="check one .eml file, or every .eml in a folder")
    s.add_argument("path")
    s.add_argument("--format", choices=["text", "md", "json", "html"], default="text")
    s.add_argument("-o", "--output", help="write the report here (single file only)")
    s.add_argument("--brand", action="append", default=[], help="a domain you trust and want lookalikes of flagged (repeatable)")
    s.add_argument("--internal", action="append", default=[], help="your own organisation's domain (repeatable)")
    m = sub.add_parser("simulate", help="write labelled practice emails as .eml files")
    m.add_argument("folder")
    m.add_argument("--seed", type=int, default=1)
    m.add_argument("-n", type=int, default=30)
    v = sub.add_parser("evaluate", help="score the checks on practice emails")
    v.add_argument("which", choices=["dev", "heldout", "hard"])
    args = p.parse_args(argv)

    if args.cmd == "scan":
        fmt = {"text": report.text, "md": report.markdown, "json": report.as_json, "html": report.html_report}[args.format]
        if os.path.isdir(args.path):
            files = sorted(os.path.join(args.path, f) for f in os.listdir(args.path) if f.lower().endswith(".eml"))
            for f in files:
                mm, fs, o = scan_one(f, args.brand, args.internal)
                v_, _ = report.verdict(fs)
                top = fs[0].check if fs else "-"
                print(f"{v_:16} {checks.score(fs):3d}  {os.path.basename(f)}  ({top})")
            return 0
        mm, fs, o = scan_one(args.path, args.brand, args.internal)
        out = fmt(mm, fs, o)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(out)
            print(f"{len(fs)} findings -> {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(out)
        return 0
    if args.cmd == "simulate":
        os.makedirs(args.folder, exist_ok=True)
        key = []
        for name, raw, label, kind, expect in simulate.batch(args.seed, args.n):
            with open(os.path.join(args.folder, name), "wb") as fh:
                fh.write(raw)
            key.append({"file": name, "label": label, "kind": kind, "expect": expect})
        with open(os.path.join(args.folder, "answers.json"), "w") as fh:
            json.dump(key, fh, indent=1)
        print(f"wrote {len(key)} emails and answers.json to {args.folder}", file=sys.stderr)
        return 0
    if args.cmd == "evaluate":
        if args.which == "hard":
            for r in hard_cases.run():
                print(" | ".join(r))
            return 0
        print(json.dumps(evaluate.run(evaluate.DEV if args.which == "dev" else evaluate.HELD_OUT), indent=1))
        return 0


if __name__ == "__main__":
    sys.exit(main())
