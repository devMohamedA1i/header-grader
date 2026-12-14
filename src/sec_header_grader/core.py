"""HTTP security header analyzer and grader."""

from __future__ import annotations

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
    return {str(k).lower(): str(v) for k, v in (headers or {}).items()}


def _cookie_issues(set_cookie):
    issues = []
    if not set_cookie:
        return issues
    cookies = set_cookie if isinstance(set_cookie, list) else [set_cookie]
    for cookie in cookies:
        lower = str(cookie).lower()
        if "secure" not in lower:
            issues.append(HeaderFinding("Set-Cookie", "cookie missing Secure", "medium"))
        if "httponly" not in lower:
            issues.append(HeaderFinding("Set-Cookie", "cookie missing HttpOnly", "medium"))
        if "samesite" not in lower:
            issues.append(HeaderFinding("Set-Cookie", "cookie missing SameSite", "low"))
        if "partitioned" in lower and "secure" not in lower:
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
    if not csp:
        penalize(20, "Content-Security-Policy", "missing CSP", "high")
    else:
        if "'unsafe-inline'" in csp and "'nonce-" not in csp:
            penalize(10, "Content-Security-Policy", "unsafe-inline without nonce", "medium")
        if "'unsafe-eval'" in csp:
            penalize(15, "Content-Security-Policy", "unsafe-eval present", "high")
        if "object-src" not in csp:
            penalize(5, "Content-Security-Policy", "CSP missing object-src restriction", "low")

    hsts = lowered.get("strict-transport-security")
    parsed = urlparse(url)
    if parsed.scheme == "https":
        if not hsts:
            penalize(15, "Strict-Transport-Security", "missing HSTS on HTTPS", "high")
        elif "max-age=" not in hsts:
            penalize(10, "Strict-Transport-Security", "HSTS missing max-age", "medium")

    if lowered.get("x-content-type-options", "").lower() != "nosniff":
        penalize(10, "X-Content-Type-Options", "missing nosniff", "medium")
    if "x-frame-options" not in lowered and "frame-ancestors" not in (csp or ""):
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
            headers[key.strip()] = value.strip()
    return grade_headers(headers)
