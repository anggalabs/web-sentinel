"""
Dynamic Application Security Testing (DAST) Module.
Tests real parameterized endpoints and GET/POST HTML forms discovered by the crawler
using non-destructive canary reflection and error anomaly checks:
1. SQL Injection Error-Based Anomaly Detection
2. Reflected Input / Cross-Site Scripting (XSS) Canary
3. Local File Inclusion (LFI) Path Traversal Anomaly
4. Active Open Redirect Header Validation
"""

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, managed_session, normalize_url
from core.ui import print_info, print_success, print_warning, print_danger, print_table, Colors

SQLI_ERROR_PATTERNS = [
    (re.compile(r"(SQL syntax.*MySQL|Warning.*mysql_|valid MySQL result|MySqlClient\.)", re.I), "MySQL"),
    (re.compile(r"(PostgreSQL.*ERROR|Warning.*\bpg_|valid PostgreSQL result|Npgsql\.)", re.I), "PostgreSQL"),
    (re.compile(r"(Driver.*SQL[\-\_\ ]*Server|OLE DB.*SQL Server|\bODBC SQL Server Driver|SQLServer JDBC)", re.I), "Microsoft SQL Server"),
    (re.compile(r"(SQLite/JDBCDriver|SQLite.Exception|System.Data.SQLite.SQLiteException|SQLITE_ERROR)", re.I), "SQLite"),
    (re.compile(r"(ORA-[0-9]{4,5}|Oracle error|Oracle.*Driver)", re.I), "Oracle DB"),
]

XSS_CANARY = 'wsntnl<"\'789>'
LFI_PAYLOAD = "../../../../etc/passwd"
LFI_PATTERN = re.compile(r"root:.*:0:0:")
REDIRECT_CANARY = "https://ws-redirect-check.example"

LFI_PARAM_HINTS = ("file", "path", "page", "doc", "view", "include", "template", "dir", "load")
REDIRECT_PARAM_HINTS = ("url", "redirect", "next", "return", "dest", "goto", "continue", "redir", "target")


def inject_param(target_url: str, param_name: str, payload: str) -> str:
    """Replace or insert a query parameter value in target_url."""
    parsed = urlparse(target_url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param_name] = [payload]
    new_query = urlencode(qs, doseq=True)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))


def _send_vector(session: PersistentSession, vector: dict, payload: str, follow_redirects: bool = True):
    """Send either a GET query payload or POST form payload for a single audit vector."""
    method = vector["method"]
    param = vector["param"]
    base_url = vector["url"]

    if method == "POST":
        form_data = dict(vector.get("sibling_fields", {}))
        form_data[param] = payload
        body = urlencode(form_data)
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        resp = session.request("POST", base_url, headers=headers, body=body, follow_redirects=follow_redirects)
        return resp, f"POST {base_url} [{param}]"

    test_url = inject_param(base_url, param, payload)
    resp = session.request("GET", test_url, follow_redirects=follow_redirects)
    return resp, test_url


def test_vector_sqli(session: PersistentSession, vector: dict):
    """Test a vector for database syntax error anomalies."""
    try:
        resp, target_desc = _send_vector(session, vector, "'")
        for pattern, db_name in SQLI_ERROR_PATTERNS:
            if pattern.search(resp["body"]):
                return {
                    "vulnerable": True,
                    "type": "SQL Injection (Error-Based)",
                    "severity": "CRITICAL",
                    "method": vector["method"],
                    "param": vector["param"],
                    "evidence": f"Leaked {db_name} syntax error in response body",
                    "url": target_desc,
                }
    except Exception:
        pass
    return None


def test_vector_xss(session: PersistentSession, vector: dict):
    """Test a vector for unescaped HTML canary reflection."""
    try:
        resp, target_desc = _send_vector(session, vector, XSS_CANARY)
        if XSS_CANARY in resp["body"]:
            content_type = resp["headers_lower"].get("content-type", "text/html").lower()
            if "html" in content_type or not content_type:
                return {
                    "vulnerable": True,
                    "type": "Reflected Cross-Site Scripting (XSS)",
                    "severity": "HIGH",
                    "method": vector["method"],
                    "param": vector["param"],
                    "evidence": f"Raw canary '{XSS_CANARY}' reflected unescaped in HTML response",
                    "url": target_desc,
                }
    except Exception:
        pass
    return None


def test_vector_lfi(session: PersistentSession, vector: dict):
    """Test file/path-related parameters for Path Traversal / LFI."""
    param = vector["param"]
    if not any(k in param.lower() for k in LFI_PARAM_HINTS):
        return None
    try:
        resp, target_desc = _send_vector(session, vector, LFI_PAYLOAD)
        if LFI_PATTERN.search(resp["body"]):
            return {
                "vulnerable": True,
                "type": "Path Traversal / LFI",
                "severity": "CRITICAL",
                "method": vector["method"],
                "param": param,
                "evidence": "Matched Linux /etc/passwd root entry in response",
                "url": target_desc,
            }
    except Exception:
        pass
    return None


def test_vector_open_redirect(session: PersistentSession, vector: dict):
    """Test redirect-like parameters for untrusted external Location header redirects."""
    param = vector["param"]
    if not any(k in param.lower() for k in REDIRECT_PARAM_HINTS):
        return None
    try:
        resp, target_desc = _send_vector(session, vector, REDIRECT_CANARY, follow_redirects=False)
        location = resp["headers_lower"].get("location", "").strip()
        if resp["status"] in (301, 302, 303, 307, 308) and location.lower().startswith(REDIRECT_CANARY):
            return {
                "vulnerable": True,
                "type": "Open Redirect",
                "severity": "MEDIUM",
                "method": vector["method"],
                "param": param,
                "evidence": f"Redirected externally to Location: {location}",
                "url": target_desc,
            }
    except Exception:
        pass
    return None


def _build_audit_vectors(
    target_url: str,
    discovered_params: list = None,
    discovered_endpoints: list = None,
    discovered_forms: list = None,
) -> list:
    """Build deduplicated list of (method, url, param, sibling_fields) audit vectors."""
    vectors = []
    seen = set()

    def add_vector(method: str, url: str, param: str, siblings: dict = None):
        parsed = urlparse(url)
        key = (method.upper(), parsed.path or "/", param)
        if key not in seen:
            seen.add(key)
            vectors.append({
                "method": method.upper(),
                "url": url,
                "param": param,
                "sibling_fields": siblings or {},
            })

    # 1. Real parameterized endpoints discovered by crawler
    for ep in (discovered_endpoints or [])[:20]:
        qs = parse_qs(urlparse(ep).query, keep_blank_values=True)
        for param in qs:
            add_vector("GET", ep, param)

    # 2. Real HTML forms discovered by crawler (GET & POST)
    for form in (discovered_forms or [])[:15]:
        action = form.get("action") or target_url
        method = form.get("method", "GET").upper()
        inputs = form.get("inputs", [])
        siblings = {inp["name"]: "test" for inp in inputs if inp.get("name")}
        for inp in inputs:
            name = inp.get("name")
            if name:
                add_vector(method, action, name, siblings=siblings)

    # 3. Fallback / standalone parameters on root target_url
    covered_params = {v["param"] for v in vectors}
    for param in (discovered_params or []):
        if param not in covered_params:
            add_vector("GET", target_url, param)

    default_test_params = ["id", "q", "search", "page", "file", "url", "user", "redirect", "view"]
    for param in default_test_params:
        add_vector("GET", target_url, param)

    return vectors


def run_dast_audit(
    target_url: str,
    discovered_params: list = None,
    discovered_endpoints: list = None,
    discovered_forms: list = None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
):
    """Main runner for DAST active vulnerability audit across discovered endpoints & forms."""
    target_url = normalize_url(target_url)
    print_info(f"Initiating Active DAST Injection Audit on: {Colors.BOLD}{target_url}{Colors.RESET}")

    vectors = _build_audit_vectors(target_url, discovered_params, discovered_endpoints, discovered_forms)
    print_info(
        f"Testing {len(vectors)} parameter vectors (endpoints + forms) across SQLi, XSS, LFI, and Open Redirect..."
    )

    findings = []

    checks = (test_vector_sqli, test_vector_xss, test_vector_lfi, test_vector_open_redirect)
    with managed_session(session, timeout=timeout, proxy_url=proxy) as sess:
        for vector in vectors:
            for check_fn in checks:
                res = check_fn(sess, vector)
                if res:
                    findings.append(res)
                    sev = res["severity"]
                    msg = f"[{sev}] {res['type']} ({res['method']} param '{res['param']}') -> {res['url']}"
                    if sev == "CRITICAL":
                        print_danger(msg)
                    else:
                        print_warning(msg)

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: sev_order.get(x["severity"], 4))

    print("\n")
    if findings:
        print_danger(f"DAST Audit identified {len(findings)} active vulnerabilities:")
        rows = [[f["severity"], f["method"], f["type"], f["param"], f["evidence"][:42]] for f in findings]
        print_table(["Severity", "Method", "Vulnerability Type", "Parameter", "Evidence"], rows)
    else:
        print_success("No direct reflection, redirect, traversal, or SQL error anomalies observed.")

    return {
        "vectors_tested": len(vectors),
        "parameters_tested": sorted({v["param"] for v in vectors}),
        "total_vulnerabilities": len(findings),
        "findings": findings,
    }
