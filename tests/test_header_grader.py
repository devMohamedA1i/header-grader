from sec_header_grader import grade_headers
from sec_header_grader.cli import main


def good_headers():
    return {
        "Content-Security-Policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Permissions-Policy": "camera=(), microphone=()",
        "Set-Cookie": "session=abc; Secure; HttpOnly; SameSite=Lax",
    }


def test_good_grade():
    grade = grade_headers(good_headers())
    assert grade.grade == "A"
    assert grade.findings == ()


def test_missing_headers_penalized():
    grade = grade_headers({})
    assert grade.score < 60
    assert any(f.header == "Content-Security-Policy" for f in grade.findings)


def test_cookie_and_csp_issues():
    headers = good_headers()
    headers["Set-Cookie"] = "session=abc"
    headers["Content-Security-Policy"] = "default-src 'self' 'unsafe-inline' 'unsafe-eval'"
    grade = grade_headers(headers)
    messages = " ".join(f.issue for f in grade.findings)
    assert "Secure" in messages
    assert "unsafe-ev" in messages or "unsafe-eval" in messages


def test_cli(capsys):
    assert main(["--json", "--header", "X-Content-Type-Options: nosniff"]) == 0
    assert '"grade"' in capsys.readouterr().out
