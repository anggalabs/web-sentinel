"""
Common Web Misconfigurations Module (CORS, Clickjacking, Dangerous HTTP Methods).
Uses PersistentSession so upstream proxy, cookies, and custom headers apply consistently.
"""

from core.ui import print_info, print_table, Colors
from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, managed_session, normalize_url, build_curl_reproducer


def _check_cors_origin(session: PersistentSession, url: str, origin: str, label: str) -> dict:
    """Test how the server reacts to a specific Origin header."""
    try:
        resp = session.request("GET", url, headers={"Origin": origin}, follow_redirects=True)
        acao = resp["headers_lower"].get("access-control-allow-origin", "")
        acac = resp["headers_lower"].get("access-control-allow-credentials", "")

        if acao == origin and acac.lower() == "true":
            return {
                "vulnerable": True,
                "severity": "HIGH",
                "detail": f"{label} ({origin}) reflected with Access-Control-Allow-Credentials: true!",
                "poc_curl": build_curl_reproducer("GET", url, headers={"Origin": origin}),
            }
        if acao == "*":
            return {
                "vulnerable": False,
                "severity": "INFO",
                "detail": "Public wildcard (*) allowed (standard for public APIs without credentials).",
            }
        if acao == origin:
            return {
                "vulnerable": True,
                "severity": "MEDIUM",
                "detail": f"{label} ({origin}) reflected without explicit credentials flag.",
                "poc_curl": build_curl_reproducer("GET", url, headers={"Origin": origin}),
            }
    except Exception as e:
        return {"vulnerable": False, "severity": "ERROR", "detail": str(e)}

    return {"vulnerable": False, "severity": "SECURE", "detail": f"{label} not reflected."}


def test_cors(session: PersistentSession, url: str) -> dict:
    """Test for arbitrary origin reflection and null-origin CORS trust."""
    evil_res = _check_cors_origin(session, url, "https://evil-attacker.com", "Arbitrary Origin")
    if evil_res["vulnerable"]:
        return evil_res

    null_res = _check_cors_origin(session, url, "null", "Null Origin")
    if null_res["vulnerable"]:
        return null_res

    return evil_res if evil_res["severity"] != "SECURE" else {
        "vulnerable": False,
        "severity": "SECURE",
        "detail": "Arbitrary and null origins not reflected or CORS disabled.",
    }


def test_clickjacking(session: PersistentSession, url: str) -> dict:
    """Test if target page lacks X-Frame-Options and CSP frame-ancestors protections."""
    try:
        resp = session.request("GET", url, follow_redirects=True)
        xfo = resp["headers_lower"].get("x-frame-options", "").upper()
        csp = resp["headers_lower"].get("content-security-policy", "").lower()

        has_csp_frame = "frame-ancestors" in csp
        has_xfo = any(tok in xfo for tok in ("DENY", "SAMEORIGIN"))

        if not has_xfo and not has_csp_frame:
            return {
                "vulnerable": True,
                "severity": "MEDIUM",
                "detail": "Missing X-Frame-Options and CSP frame-ancestors. Site may be frameable.",
            }
        protection = f"XFO: {xfo}" if has_xfo else "CSP frame-ancestors"
        return {
            "vulnerable": False,
            "severity": "SECURE",
            "detail": f"Protected via {protection}.",
        }
    except Exception as e:
        return {"vulnerable": False, "severity": "ERROR", "detail": str(e)}


def test_http_methods(session: PersistentSession, url: str) -> dict:
    """Check if dangerous HTTP methods (TRACE / PUT / DELETE) appear advertised or enabled."""
    try:
        opts = session.request("OPTIONS", url, follow_redirects=False)
        allow_hdr = opts["headers_lower"].get("allow", "")
        risky = [m for m in ("TRACE", "PUT", "DELETE") if m in allow_hdr.upper()]

        trace_resp = session.request("TRACE", url, follow_redirects=False)
        if trace_resp["status"] == 200 and "TRACE" in trace_resp["body"].upper():
            return {
                "vulnerable": True,
                "severity": "MEDIUM",
                "detail": "HTTP TRACE method enabled and echoes request (Cross-Site Tracing risk).",
                "poc_curl": build_curl_reproducer("TRACE", url),
            }
        if risky:
            return {
                "vulnerable": True,
                "severity": "LOW",
                "detail": f"OPTIONS advertises potentially risky methods: {', '.join(risky)}",
            }
    except Exception as e:
        return {"vulnerable": False, "severity": "ERROR", "detail": str(e)}

    return {"vulnerable": False, "severity": "SECURE", "detail": "No risky HTTP methods detected."}


def run_misconfig_auditor(
    url: str,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
):
    """Main runner for Web Misconfiguration Checks (CORS, Clickjacking, HTTP Methods)."""
    url = normalize_url(url)
    print_info(f"Auditing common misconfigurations for: {Colors.BOLD}{url}{Colors.RESET}")

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=True) as sess:
        print_info("Testing CORS (Arbitrary & Null Origin)...")
        cors_res = test_cors(sess, url)

        print_info("Testing Clickjacking frame protection...")
        click_res = test_clickjacking(sess, url)

        print_info("Testing dangerous HTTP methods (OPTIONS / TRACE)...")
        methods_res = test_http_methods(sess, url)

    results_table = [
        ["CORS Reflection", cors_res["severity"], cors_res["detail"]],
        ["Clickjacking Check", click_res["severity"], click_res["detail"]],
        ["HTTP Methods / TRACE", methods_res["severity"], methods_res["detail"]],
    ]

    print("\n")
    print_table(["Test Name", "Verdict", "Observation"], results_table)

    return {
        "cors": cors_res,
        "clickjacking": click_res,
        "http_methods": methods_res,
    }
