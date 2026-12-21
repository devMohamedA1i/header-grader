"""HTTP security header analyzer and grader."""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True, slots=True)
class HeaderFinding:
    header: str
    issue: str
    severity: str

    def to_dict(self):
        return {"header": self.header, "issue": self.issue, "severity": self.severity}


@dataclass(frozen=True, slots=True)
class HeaderGrade:
    score: int
    grade: str
    findings: tuple[HeaderFinding, ...]
    headers: dict

    def to_dict(self):
        return {
            "score": self.score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
            "headers": self.headers,
        }


def _lower(headers):
    out = {}
    for k, v in (headers or {}).items():
        key = str(k).lower()
        if isinstance(v, (list, tuple)):
            out[key] = [str(item) for item in v]
        else:
            out[key] = str(v)
    return out


def _cookie_issues(set_cookie):
    issues = []
    if not set_cookie:
        return issues
    cookies = set_cookie if isinstance(set_cookie, list) else [set_cookie]
    for cookie in cookies:
        parts = [p.strip() for p in str(cookie).split(";")]
        attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:] if p}
        if "secure" not in attrs:
            issues.append(HeaderFinding("Set-Cookie", "cookie missing Secure", "medium"))
        if "httponly" not in attrs:
            issues.append(HeaderFinding("Set-Cookie", "cookie missing HttpOnly", "medium"))
        if "samesite" not in attrs:
            issues.append(HeaderFinding("Set-Cookie", "cookie missing SameSite", "low"))
        if "partitioned" in attrs and "secure" not in attrs:
            issues.append(HeaderFinding("Set-Cookie", "Partitioned cookie requires Secure", "high"))
    return issues


def grade_headers(headers, url="https://example.com"):
    lowered = _lower(headers)
    findings = []
    score = 100

    def penalize(points, header, issue, severity="medium"):
        nonlocal score
        score -= points
        findings.append(HeaderFinding(header, issue, severity))

    csp = lowered.get("content-security-policy")
    csp_lower = str(csp).lower() if csp else ""
    if not csp:
        penalize(20, "Content-Security-Policy", "missing CSP", "high")
    else:
        if "'unsafe-inline'" in csp_lower and "'nonce-" not in csp_lower:
            penalize(10, "Content-Security-Policy", "unsafe-inline without nonce", "medium")
        if "'unsafe-eval'" in csp_lower:
            penalize(15, "Content-Security-Policy", "unsafe-eval present", "high")
        if "object-src" not in csp_lower:
            penalize(5, "Content-Security-Policy", "CSP missing object-src restriction", "low")

    hsts = lowered.get("strict-transport-security")
    hsts_lower = str(hsts).lower() if hsts else ""
    parsed = urlparse(url)
    if parsed.scheme.lower() == "https":
        if not hsts:
            penalize(15, "Strict-Transport-Security", "missing HSTS on HTTPS", "high")
        elif not re.search(r"\bmax-age\s*=\s*[1-9]\d*", hsts_lower):
            penalize(10, "Strict-Transport-Security", "HSTS missing max-age", "medium")

    if str(lowered.get("x-content-type-options", "")).strip().lower() != "nosniff":
        penalize(10, "X-Content-Type-Options", "missing nosniff", "medium")
    if "x-frame-options" not in lowered and "frame-ancestors" not in csp_lower:
        penalize(10, "X-Frame-Options", "missing clickjacking protection", "medium")
    if "referrer-policy" not in lowered:
        penalize(5, "Referrer-Policy", "missing referrer policy", "low")
    if "cross-origin-opener-policy" not in lowered:
        penalize(5, "Cross-Origin-Opener-Policy", "missing COOP", "low")
    if "cross-origin-embedder-policy" not in lowered:
        penalize(5, "Cross-Origin-Embedder-Policy", "missing COEP", "low")
    if "permissions-policy" not in lowered:
        penalize(5, "Permissions-Policy", "missing permissions policy", "low")

    cookie_findings = _cookie_issues(lowered.get("set-cookie"))
    for finding in cookie_findings:
        findings.append(finding)
        score -= {"high": 10, "medium": 5, "low": 2}.get(finding.severity, 3)

    score = max(0, min(100, score))
    grade = (
        "A"
        if score >= 90
        else "B"
        if score >= 80
        else "C"
        if score >= 70
        else "D"
        if score >= 60
        else "F"
    )
    normalized = {k: v for k, v in lowered.items()}
    return HeaderGrade(score, grade, tuple(findings), normalized)


def grade_from_lines(lines):
    headers = {}
    for line in lines or []:
        if ":" in line:
            key, value = line.split(":", 1)
            k = key.strip()
            v = value.strip()
            if k.lower() == "set-cookie":
                existing = next((ek for ek in headers if ek.lower() == "set-cookie"), None)
                if existing is not None:
                    prev = headers[existing]
                    headers[existing] = [*prev, v] if isinstance(prev, list) else [prev, v]
                else:
                    headers[k] = v
            else:
                headers[k] = v
    return grade_headers(headers)
