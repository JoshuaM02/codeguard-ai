"""Command line entry point."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from codeguard.analyzer import analyze_source, evaluate_task


def main() -> None:
    parser = argparse.ArgumentParser(prog="codeguard")
    subparsers = parser.add_subparsers(dest="command", required=True)
    analyze = subparsers.add_parser("analyze")
    analyze.add_argument("source")
    analyze.add_argument("--json", action="store_true")
    evaluate = subparsers.add_parser("evaluate")
    evaluate.add_argument("source")
    evaluate.add_argument("spec")
    args = parser.parse_args()

    try:
        source = Path(args.source).read_text(encoding="utf-8")
        if args.command == "analyze":
            result = analyze_source(source).to_dict()
            if not args.json:
                print(f"Risk score (heuristic): {result['risk_score']}/100")
                print(f"Findings: {len(result['findings'])}")
                for finding in result["findings"]:
                    print(
                        f"{finding['severity']} {finding['rule_id']} "
                        f"line {finding['line']}: {finding['message']}"
                    )
                return
        else:
            spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
            if not isinstance(spec, dict):
                raise ValueError("task spec must be a JSON object")
            result = evaluate_task(source, spec)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"codeguard: error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
