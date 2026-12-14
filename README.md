# sec-header-grader

HTTP security header analyzer grading HSTS, CSP, COOP/COEP, Referrer-Policy, Permissions-Policy, and cookie flags.
A Python package for application security and software supply-chain safety that runs locally, with a test suite designed to pass completely offline.

## Problem

Security headers are easy to half-configure. This grader scores the full set, explains each deduction, and checks cookie attributes.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Grade headers:

```bash
sec-header-grader --header 'Strict-Transport-Security: max-age=31536000' --header 'X-Content-Type-Options: nosniff' --json
```

3. Fail CI below B:

```bash
sec-header-grader --fail-on-c --header 'Content-Security-Policy: default-src '\''self'\'''
```

## Architecture

Checks cover CSP quality (unsafe-inline/eval, object-src), HTTPS HSTS, nosniff, clickjacking, referrer policy, COOP/COEP, permissions policy, and Set-Cookie Secure/HttpOnly/SameSite/Partitioned rules. Scores map to A–F grades.

## Usage

```python
from sec_header_grader import grade_headers

print(grade_headers({"X-Content-Type-Options": "nosniff"}).to_dict())
```

CLI flags: `--url`, repeated `--header`, `--json`, and `--fail-on-c`.

## License

Apache-2.0. See [LICENSE](LICENSE).
