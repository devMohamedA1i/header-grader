"""CLI for sec-header-grader."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .core import grade_headers


def build_parser():
    p = argparse.ArgumentParser(
        prog="sec-header-grader", description="Grade HTTP security headers."
    )
    p.add_argument("--url", default="https://example.com")
    p.add_argument("--header", action="append", default=[], help="header assignment Name: value")
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on-c", action="store_true", help="exit 1 below grade B")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        headers = {}
        for raw in args.header:
            if ":" not in raw:
                raise ValueError(f"header must use Name: value, got {raw}")
            key, value = raw.split(":", 1)
            headers[key.strip()] = value.strip()
        grade = grade_headers(headers, url=args.url)
        if args.json:
            print(json.dumps(grade.to_dict(), indent=2))
        else:
            print(f"grade={grade.grade} score={grade.score}")
            for finding in grade.findings:
                print(f"- {finding.header}: {finding.issue}")
        return 1 if args.fail_on_c and grade.grade not in {"A", "B"} else 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
