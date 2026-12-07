"""
Security Headers (Presence + Policy Quality), WAF Detection, Cookie Flags & Tech/Version Fingerprinting.
"""

import re
from core.ui import print_info, print_success, print_warning, print_danger, print_table, Colors
from core.config import DEFAULT_TIMEOUT, WAF_SIGNATURES
from core.http_client import PersistentSession, managed_session, normalize_url

SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "desc": "Forces HTTPS connections (HSTS)",
        "recommendation": "max-age=31536000; includeSubDomains; preload",
    },
    "Content-Security-Policy": {
        "desc": "Mitigates XSS and data injection",
        "recommendation": "Define trusted script sources",
    },
    "X-Frame-Options": {
        "desc": "Mitigates Clickjacking attacks",
        "recommendation": "DENY or SAMEORIGIN",
    },
    "X-Content-Type-Options": {
        "desc": "Prevents MIME-type sniffing",
        "recommendation": "nosniff",
    },
    "Referrer-Policy": {
        "desc": "Controls referrer information leakage",
        "recommendation": "strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "desc": "Controls browser features (camera, mic, etc.)",
        "recommendation": "Restrict unused sensors and APIs",
    },
}

TECH_SIGNATURES = {
    "Cloudflare": ["cf-ray", "cloudflare"],
    "Nginx": ["nginx"],
    "Apache": ["apache"],
    "LiteSpeed": ["litespeed"],
    "IIS / ASP.NET": ["iis", "asp.net", "x-aspnet-version"],
    "PHP": ["php", "x-powered-by: php"],
    "WordPress": ["wp-content", "wp-includes", "wordpress"],
    "Laravel": ["laravel_session", "x-powered-by: laravel"],
    "Django": ["csrftoken", "django"],
    "Node.js / Express": ["x-powered-by: express"],
    "Next.js": ["__next", "_next/static"],
    "FastAPI / Starlette": ["fastapi", "starlette"],
    "Spring Boot": ["x-application-context", "whitelabel error page"],
}

JS_LIB_VERSION_REGEX = re.compile(
    r"(?i)(jquery|bootstrap|lodash|axios|moment|vue|react|angular|dompurify|handlebars|underscore)[-.@/]+v?([0-9]+\.[0-9]+\.[0-9]+)"
)
BANNER_VERSION_REGEX = re.compile(r"([A-Za-z][A-Za-z0-9._-]+)/([0-9]+(?:\.[0-9]+)+)")


def inspect_header_quality(headers_lower: dict) -> list:
    """Inspect present security headers for weak or overly permissive policies."""
    warnings = []

    hsts = headers_lower.get("strict-transport-security", "")
    if hsts:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if not m:
            warnings.append({"header": "Strict-Transport-Security", "severity": "LOW",
                             "issue": "HSTS header present without a valid max-age directive."})
        else:
            age = int(m.group(1))
            if age < 15552000:  # < 180 days
                warnings.append({"header": "Strict-Transport-Security", "severity": "LOW",
                                 "issue": f"HSTS max-age={age} is below recommended 15552000s (6 months)."})

    csp = headers_lower.get("content-security-policy", "")
    if csp:
        low_csp = csp.lower()
        weak_bits = []
        if "'unsafe-inline'" in low_csp:
            weak_bits.append("'unsafe-inline'")
        if "'unsafe-eval'" in low_csp:
            weak_bits.append("'unsafe-eval'")
        if re.search(r"(?:default-src|script-src)[^;]*\s\*(?:\s|;|$)", low_csp):
            weak_bits.append("wildcard '*'")
        if weak_bits:
            warnings.append({
                "header": "Content-Security-Policy",
                "severity": "MEDIUM",
                "issue": f"Permissive CSP directives detected: {', '.join(weak_bits)}.",
            })

    xfo = headers_lower.get("x-frame-options", "").strip().upper()
    if xfo and not any(tok in xfo for tok in ("DENY", "SAMEORIGIN")):
        warnings.append({"header": "X-Frame-Options", "severity": "LOW",
                         "issue": f"Unrecognized or deprecated X-Frame-Options value: '{xfo}'."})

    xcto = headers_lower.get("x-content-type-options", "").strip().lower()
    if xcto and xcto != "nosniff":
        warnings.append({"header": "X-Content-Type-Options", "severity": "LOW",
                         "issue": f"Expected 'nosniff', found '{xcto}'."})

    refp = headers_lower.get("referrer-policy", "").strip().lower()
    if refp in ("unsafe-url", "no-referrer-when-downgrade"):
        warnings.append({"header": "Referrer-Policy", "severity": "LOW",
                         "issue": f"Weak Referrer-Policy '{refp}' may leak URL paths/queries to third parties."})

    return warnings


def detect_waf(headers_lower: dict, body: str) -> list:
    """Identify potential Web Application Firewalls from headers and body markers."""
    detected = []
    combined_vals = " ".join(f"{k}: {v}" for k, v in headers_lower.items()).lower()
    body_lower = body[:16384].lower()

    for waf_name, sig in WAF_SIGNATURES.items():
        if any(h in headers_lower for h in sig["headers"]):
            detected.append(waf_name)
            continue
        if any(v in combined_vals or v in body_lower for v in sig["values"]):
            detected.append(waf_name)
    return detected


def audit_cookie_flags(set_cookies: list) -> list:
    """Inspect Set-Cookie headers for missing HttpOnly, Secure, or SameSite flags."""
    issues = []
    for raw_cookie in set_cookies:
        name = raw_cookie.split("=", 1)[0].strip()
        lower = raw_cookie.lower()
        missing = []
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "secure" not in lower:
            missing.append("Secure")
        if "samesite" not in lower:
            missing.append("SameSite")
        if missing:
            issues.append({"cookie": name, "missing_flags": missing})
    return issues


def extract_versions(headers_lower: dict, body: str) -> tuple:
    """Extract server/runtime banner versions and frontend npm package versions."""
    banner_versions = {}
    for hdr in ("server", "x-powered-by", "x-aspnet-version"):
        val = headers_lower.get(hdr, "")
        for name, ver in BANNER_VERSION_REGEX.findall(val):
            banner_versions[name] = ver

    npm_packages = {}
    for pkg, ver in JS_LIB_VERSION_REGEX.findall(body):
        npm_packages[pkg.lower()] = ver

    return banner_versions, npm_packages


def analyze_headers_and_tech(
    url: str,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
):
    """Fetch headers and page content to analyze security headers, policy quality,
    WAF presence, Set-Cookie flags, and tech stack / library versions."""
    url = normalize_url(url)
    print_info(f"Auditing Security Headers & Tech for: {Colors.BOLD}{url}{Colors.RESET}")

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=True) as sess:
        try:
            resp = sess.request("GET", url, follow_redirects=True)
            headers_lower = resp["headers_lower"]
            body = resp["body"][:65536]
            set_cookies = resp.get("set_cookies", [])
        except Exception as e:
            print_danger(f"Failed to connect to {url}: {e}")
            return {"error": str(e)}

    header_warnings = inspect_header_quality(headers_lower)
    weak_headers = {w["header"] for w in header_warnings}

    header_rows = []
    headers_audit = {}
    missing_count = 0

    for sec_header, meta in SECURITY_HEADERS.items():
        val = headers_lower.get(sec_header.lower())
        if val:
            if sec_header in weak_headers:
                status = f"{Colors.YELLOW}WEAK{Colors.RESET}"
                headers_audit[sec_header] = "WEAK"
            else:
                status = f"{Colors.GREEN}PASS{Colors.RESET}"
                headers_audit[sec_header] = "PASS"
            val_display = (val[:32] + "...") if len(val) > 32 else val
        else:
            status = f"{Colors.RED}MISSING{Colors.RESET}"
            headers_audit[sec_header] = "MISSING"
            val_display = meta["recommendation"]
            missing_count += 1
        header_rows.append([sec_header, status, val_display])

    print("\n")
    print_table(["Security Header", "Status", "Value / Recommendation"], header_rows)

    for hw in header_warnings:
        print_warning(f"Weak {hw['header']}: {hw['issue']}")

    detected_tech = []
    combined_raw = ("\n".join(f"{k}: {v}" for k, v in headers_lower.items()) + "\n" + body).lower()

    for tech_name, signatures in TECH_SIGNATURES.items():
        if any(sig.lower() in combined_raw for sig in signatures):
            detected_tech.append(tech_name)

    wafs = detect_waf(headers_lower, body)
    cookie_issues = audit_cookie_flags(set_cookies)
    banner_versions, npm_packages = extract_versions(headers_lower, body)

    server_header = headers_lower.get("server", "Not Disclosed")
    powered_by = headers_lower.get("x-powered-by", "Not Disclosed")

    print("\n")
    print_info(f"Server Banner : {Colors.CYAN}{server_header}{Colors.RESET}")
    print_info(f"X-Powered-By  : {Colors.CYAN}{powered_by}{Colors.RESET}")
    if wafs:
        print_warning(f"WAF Detected  : {Colors.YELLOW}{', '.join(wafs)}{Colors.RESET}")
    if detected_tech:
        print_success(f"Detected Tech : {Colors.GREEN}{', '.join(detected_tech)}{Colors.RESET}")
    else:
        print_info("No specific frameworks detected in signatures.")

    if npm_packages:
        pkg_str = ", ".join(f"{k} v{v}" for k, v in npm_packages.items())
        print_info(f"JS Libraries  : {Colors.CYAN}{pkg_str}{Colors.RESET}")

    if cookie_issues:
        for ci in cookie_issues:
            print_warning(f"Cookie '{ci['cookie']}' missing flags: {', '.join(ci['missing_flags'])}")

    return {
        "final_url": resp.get("url", url),
        "server": server_header,
        "x_powered_by": powered_by,
        "waf_detected": wafs,
        "missing_headers_count": missing_count,
        "weak_headers_count": len(header_warnings),
        "header_warnings": header_warnings,
        "detected_technologies": detected_tech,
        "banner_versions": banner_versions,
        "detected_packages": npm_packages,
        "cookie_issues": cookie_issues,
        "headers_audit": headers_audit,
    }
