"""Command-line interface for SecureFlow."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from secureflow import __version__
from secureflow.scanner import scan_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secureflow",
        description="Scan source code for common security-risk patterns. Scanned code is never executed.",
    )
    parser.add_argument("path", nargs="?", default=".", help="File or directory to scan (default: current directory)")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="Output format")
    parser.add_argument("--fail-on", choices=("none", "low", "medium", "high"), default="none", help="Exit non-zero when a finding at this severity or above is present")
    parser.add_argument("--version", action="version", version=f"SecureFlow {__version__}")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        findings = scan_path(Path(args.path))
    except (FileNotFoundError, NotADirectoryError) as exc:
        print(f"secureflow: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        print(json.dumps({"tool": "SecureFlow", "version": __version__, "findings": [f.to_dict() for f in findings]}, indent=2))
    else:
        print(f"SecureFlow {__version__} — {len(findings)} finding(s)")
        if not findings:
            print("No matching patterns found.")
        for item in findings:
            print(f"[{item.severity.upper()}] {item.rule_id} {item.file}:{item.line} — {item.title}")
            print(f"  {item.message}")
            print(f"  Recommendation: {item.recommendation}")
        counts = Counter(item.severity for item in findings)
        if findings:
            print("\nSummary: " + ", ".join(f"{level}={counts[level]}" for level in ("high", "medium", "low") if counts[level]))

    threshold = {"none": 99, "low": 1, "medium": 2, "high": 3}[args.fail_on]
    severity_rank = {"low": 1, "medium": 2, "high": 3}
    return 1 if any(severity_rank[item.severity] >= threshold for item in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
