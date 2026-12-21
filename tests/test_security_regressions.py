from sec_header_grader.core import grade_from_lines, grade_headers


def test_cookie_name_does_not_spoof_attributes():
    res = grade_headers({"Set-Cookie": "secure_httponly_samesite=1"})
    issues = {f.issue for f in res.findings if f.header == "Set-Cookie"}
    assert "cookie missing Secure" in issues
    assert "cookie missing HttpOnly" in issues
    assert "cookie missing SameSite" in issues


def test_multiple_set_cookie_headers_all_checked():
    res = grade_from_lines(
        [
            "Set-Cookie: a=1; Secure; HttpOnly; SameSite=Lax",
            "Set-Cookie: b=2",
        ]
    )
    issues = [f.issue for f in res.findings if f.header == "Set-Cookie"]
    assert "cookie missing Secure" in issues


def test_hsts_max_age_zero_and_uppercase_csp_caught():
    res = grade_headers(
        {
            "Strict-Transport-Security": "MAX-AGE=0",
            "Content-Security-Policy": "default-src 'self' 'UNSAFE-EVAL'",
        }
    )
    issues = {f.issue for f in res.findings}
    assert "HSTS missing max-age" in issues
    assert "unsafe-eval present" in issues
