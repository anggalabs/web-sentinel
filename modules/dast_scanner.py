"""
Dynamic Application Security Testing (DAST) Module.
Tests real parameterized endpoints and GET/POST HTML forms discovered by the crawler
using non-destructive canary reflection and error anomaly checks:
1. SQL Injection Error-Based Anomaly Detection
2. Reflected Input / Cross-Site Scripting (XSS) Canary
3. Local File Inclusion (LFI) Path Traversal Anomaly
4. Active Open Redirect Header Validation
5. Blind SQLi / SSTI / SSRF / OS command timing checks (sequential, re-confirmed)
6. Critical-surface checks on already-discovered vectors only (bounded, sequential):
   inert-marker file-upload extension acceptance, JSON mass assignment with a
   benign non-privilege marker field, and JSON prototype pollution verified by
   a fresh-object differential. None of these probes sends executable content,
   raises real privileges, or claims code execution without direct proof.
"""

import re
import json
import time
import threading
import uuid
from concurrent.futures import as_completed
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, quote, urljoin

from core.config import DEFAULT_TIMEOUT
from core.concurrency import ScanThreadPool, ScanCancelled
from core.http_client import PersistentSession, managed_session, normalize_url, build_curl_reproducer
from core.ui import print_info, print_success, print_warning, print_danger, print_table, Colors

SQLI_ERROR_PATTERNS = [
    (re.compile(r"(SQL syntax.*MySQL|Warning.*mysql_|valid MySQL result|MySqlClient\.)", re.I), "MySQL"),
    (re.compile(r"(PostgreSQL.*ERROR|Warning.*\bpg_|valid PostgreSQL result|Npgsql\.|unterminated quoted string at or near)", re.I), "PostgreSQL"),
    (re.compile(r"(Driver.*SQL[\-\_\ ]*Server|OLE DB.*SQL Server|\bODBC SQL Server Driver|SQLServer JDBC)", re.I), "Microsoft SQL Server"),
    (re.compile(r"(SQLite/JDBCDriver|SQLite.Exception|System.Data.SQLite.SQLiteException|SQLITE_ERROR)", re.I), "SQLite"),
    (re.compile(r"(ORA-[0-9]{4,5}|Oracle error|Oracle.*Driver)", re.I), "Oracle DB"),
    (re.compile(r"(MongoError|BSONTypeError|CastError to ObjectId|SequelizeDatabaseError|PrismaClientKnownRequestError)", re.I), "ORM / NoSQL"),
]

XSS_CANARY = 'wsntnl<"\'789>'
XSS_CONTEXT_PROBE = 'wsx"a\'b<c>d'
LFI_PAYLOAD = "../../../../etc/passwd"
LFI_PAYLOADS = (
    ("../../../../etc/passwd", re.compile(r"root:.*:0:0:"), "Linux /etc/passwd"),
    ("....//....//....//....//etc/passwd", re.compile(r"root:.*:0:0:"), "Linux /etc/passwd (traversal filter bypass)"),
    ("..\\..\\..\\..\\windows\\win.ini", re.compile(r"\[fonts\]|\[extensions\]", re.I), "Windows win.ini"),
    ("php://filter/convert.base64-encode/resource=index.php", re.compile(r"PD9waHA"), "PHP filter base64 disclosure"),
)
LFI_PATTERN = re.compile(r"root:.*:0:0:")
REDIRECT_HOST = "ws-redirect-check.example"
REDIRECT_CANARY = f"https://{REDIRECT_HOST}"
_BODY_REDIRECT_RE = re.compile(
    r"""(?:window\.location(?:\.href)?\s*=\s*|location\.replace\(|http-equiv=["']?refresh["']?[^>]*content=["'][^"']*url=)[^"'\n>]*ws-redirect-check\.example""",
    re.I,
)

LFI_PARAM_HINTS = ("file", "path", "page", "doc", "view", "include", "template", "dir", "load")
REDIRECT_PARAM_HINTS = ("url", "redirect", "next", "return", "dest", "goto", "continue", "redir", "target")
SSRF_PARAM_HINTS = (
    "url", "uri", "link", "src", "dest", "target", "webhook", "callback",
    "endpoint", "feed", "fetch", "proxy", "host", "domain", "image", "avatar",
    "redirect", "next", "return",
)

# --- Blind / inference payloads ---------------------------------------------------------
# Delay (seconds) a time-based payload asks the backend to sleep. Kept small to stay
# non-destructive; detection re-confirms before reporting to avoid false positives from
# network jitter.
SLEEP_SECONDS = 5

# Time-based SQLi, one payload per common engine. {s} is the sleep duration.
SQLI_TIME_PAYLOADS = [
    "1' AND SLEEP({s})-- -",                      # MySQL
    "1' AND (SELECT 1 FROM PG_SLEEP({s}))-- -",    # PostgreSQL
    "1'; WAITFOR DELAY '0:0:{s}'-- -",             # MSSQL
    "1 AND SLEEP({s})",                            # MySQL numeric
]

# Boolean-based blind SQLi: a TRUE pair and a FALSE pair should produce clearly different
# responses when the parameter reaches a SQL query.
SQLI_BOOL_TRUE = "1' AND '1'='1"
SQLI_BOOL_FALSE = "1' AND '1'='2"

# SSTI: distinct arithmetic so a coincidental "49" in the page cannot cause a false hit.
SSTI_PROBES = [
    ("{{71*71}}", "5041"),      # Jinja2 / Twig
    ("${72*72}", "5184"),       # FreeMarker / JSP EL
    ("#{73*73}", "5329"),       # Ruby / some EL
    ("{73*73}", "5329"),
]

# Time-based OS command injection (sleep only — no data access or state change).
CMDI_TIME_PAYLOADS = [
    "; sleep {s}",
    "| sleep {s}",
    "`sleep {s}`",
    "$(sleep {s})",
    "& ping -n {s} 127.0.0.1",   # Windows fallback (~1s per count)
]


def _timed_send(session, vector, payload, follow_redirects=True):
    """Send a vector payload and return (resp, elapsed_seconds, desc)."""
    start = time.monotonic()
    resp, desc = _send_vector(session, vector, payload, follow_redirects=follow_redirects)
    return resp, time.monotonic() - start, desc


def inject_param(target_url: str, param_name: str, payload: str) -> str:
    """Replace or insert a query parameter value in target_url."""
    parsed = urlparse(target_url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param_name] = [payload]
    new_query = urlencode(qs, doseq=True)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))


def _send_vector(session: PersistentSession, vector: dict, payload: str, follow_redirects: bool = True):
    """Send a GET query, POST form, or JSON API body payload for a single audit vector."""
    method = vector["method"]
    param = vector["param"]
    base_url = vector["url"]
    content_type = vector.get("content_type", "form")

    if content_type == "path":
        tpl = vector.get("url_template") or ""
        encoded = quote(str(payload), safe="")
        if tpl and f"{{{param}}}" in tpl:
            target_url = tpl.replace(f"{{{param}}}", encoded)
        else:
            parsed = urlparse(base_url)
            parts = parsed.path.rstrip("/").split("/")
            if len(parts) > 1:
                parts[-1] = encoded
            new_path = "/".join(parts) or "/"
            target_url = urlunparse((parsed.scheme, parsed.netloc, new_path, parsed.params, parsed.query, parsed.fragment))
        resp = session.request(method, target_url, follow_redirects=follow_redirects)
        return resp, f"{method} {target_url} [path:{param}]"

    if content_type == "json" and method in ("POST", "PUT", "PATCH"):
        json_data = dict(vector.get("sibling_fields", {}))
        json_data[param] = payload
        body = json.dumps(json_data)
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        resp = session.request(method, base_url, headers=headers, body=body, follow_redirects=follow_redirects)
        return resp, f"{method} {base_url} [json:{param}]"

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
    """Test a vector for database/ORM/NoSQL syntax error anomalies across quote variants."""
    for probe in ("'", '"', "')", "'))"):
        try:
            resp, target_desc = _send_vector(session, vector, probe)
            if resp.get("status") in (403, 406):
                return {"_waf_blocked": True}
            for pattern, db_name in SQLI_ERROR_PATTERNS:
                if pattern.search(resp["body"]):
                    return {
                        "vulnerable": True,
                        "type": "SQL Injection (Error-Based)",
                        "severity": "CRITICAL",
                        "method": vector["method"],
                        "param": vector["param"],
                        "evidence": f"Leaked {db_name} syntax error with probe '{probe}' in response body",
                        "url": target_desc,
                    }
        except Exception:
            continue
    return None


def _detect_xss_context(body: str) -> str:
    """Detect whether XSS_CONTEXT_PROBE broke out of HTML tag, attribute, or JS string context."""
    if not body:
        return ""
    if XSS_CONTEXT_PROBE in body:
        return "Unescaped HTML reflection (`<c>` and quotes unescaped)"
    if re.search(r'<[a-zA-Z0-9_-]+[^>]*=\s*"[^"\n>]*wsx"a', body):
        return "Unescaped double-quote breakout inside HTML attribute"
    if re.search(r"<[a-zA-Z0-9_-]+[^>]*=\s*'[^'\n>]*wsx[^'\n<]{0,12}'b", body):
        return "Unescaped single-quote breakout inside HTML attribute"
    if re.search(r'<script[^>]*>[^<]*(?:"[^"\n<]*wsx"a|\'[^\'\n<]*wsx[^\'\n<]{0,12}\'b)', body, re.I | re.S):
        return "Unescaped quote reflection inside inline <script> JS context"
    return ""


def _confirm_param_reflection(session: PersistentSession, vector: dict) -> tuple:
    """Re-request the vector with a fresh random alnum marker to confirm the parameter CAUSALLY
    reflects caller input (kills non-causal / cached / pre-existing-string false positives).

    Returns (confirmed: bool, snippet: str).
    """
    marker = "wsr" + uuid.uuid4().hex[:12]
    try:
        resp, _desc = _send_vector(session, vector, marker)
    except Exception:
        return False, ""
    body = resp.get("body", "") or ""
    ctype = resp["headers_lower"].get("content-type", "text/html").lower()
    is_html = "html" in ctype or not ctype
    if is_html and marker in body:
        idx = body.find(marker)
        snippet = body[max(0, idx - 40):idx + len(marker) + 40]
        return True, snippet.replace("\n", " ").strip()
    return False, ""


def test_vector_xss(session: PersistentSession, vector: dict):
    """Test a vector for unescaped HTML canary reflection or context-aware XSS breakout."""
    try:
        resp, target_desc = _send_vector(session, vector, XSS_CANARY)
        if resp.get("status") in (403, 406):
            return {"_waf_blocked": True}
        content_type = resp["headers_lower"].get("content-type", "text/html").lower()
        is_html = "html" in content_type or not content_type
        if XSS_CANARY in resp["body"] and is_html:
            confirmed, snippet = _confirm_param_reflection(session, vector)
            if not confirmed:
                return None  # non-causal / transient reflection — suppress false positive
            return {
                "vulnerable": True,
                "type": "Reflected Cross-Site Scripting (XSS)",
                "severity": "HIGH",
                "method": vector["method"],
                "param": vector["param"],
                "evidence": f"Raw canary '{XSS_CANARY}' reflected unescaped in HTML response (confirmed via random-marker re-request)",
                "evidence_snippet": snippet,
                "url": target_desc,
                "confidence": "confirmed",
            }

        # Context-aware fallback when '<' was encoded or WAF stripped the primary canary
        if is_html:
            c_resp, c_desc = _send_vector(session, vector, XSS_CONTEXT_PROBE)
            c_ctype = c_resp["headers_lower"].get("content-type", "text/html").lower()
            if "html" in c_ctype or not c_ctype:
                ctx_reason = _detect_xss_context(c_resp.get("body", ""))
                if ctx_reason:
                    confirmed, snippet = _confirm_param_reflection(session, vector)
                    if not confirmed:
                        return None  # context breakout not causally confirmed — suppress false positive
                    return {
                        "vulnerable": True,
                        "type": "Reflected Cross-Site Scripting (XSS)",
                        "severity": "HIGH",
                        "method": vector["method"],
                        "param": vector["param"],
                        "evidence": ctx_reason,
                        "evidence_snippet": snippet,
                        "url": c_desc,
                        "confidence": "confirmed",
                    }
    except Exception:
        pass
    return None


def test_vector_lfi(session: PersistentSession, vector: dict):
    """Test file/path-related parameters for multi-OS Path Traversal / LFI & wrapper leaks."""
    param = vector["param"]
    if not any(k in param.lower() for k in LFI_PARAM_HINTS):
        return None
    for payload, pattern, desc_label in LFI_PAYLOADS:
        try:
            resp, target_desc = _send_vector(session, vector, payload)
            if pattern.search(resp["body"]):
                return {
                    "vulnerable": True,
                    "type": "Path Traversal / LFI",
                    "severity": "CRITICAL",
                    "method": vector["method"],
                    "param": param,
                    "evidence": f"Matched {desc_label} signature in response",
                    "url": target_desc,
                }
        except Exception:
            continue
    return None


def _is_external_canary_redirect(location: str) -> bool:
    loc = (location or "").strip()
    if not loc:
        return False
    parsed = urlparse(loc if "://" in loc or loc.startswith("//") else "")
    host = (parsed.hostname or "").lower()
    return host == REDIRECT_HOST or host.endswith("." + REDIRECT_HOST)


def test_vector_open_redirect(session: PersistentSession, vector: dict):
    """Test redirect-like parameters across direct, protocol-relative, and @-bypass variants."""
    param = vector["param"]
    if not any(k in param.lower() for k in REDIRECT_PARAM_HINTS):
        return None
    target_host = urlparse(vector["url"]).hostname or "trusted.local"
    probes = (
        REDIRECT_CANARY,
        f"//{REDIRECT_HOST}",
        f"https://{target_host}@{REDIRECT_HOST}",
    )
    for probe in probes:
        try:
            resp, target_desc = _send_vector(session, vector, probe, follow_redirects=False)
            location = resp["headers_lower"].get("location", "").strip()
            if resp["status"] in (301, 302, 303, 307, 308) and _is_external_canary_redirect(location):
                return {
                    "vulnerable": True,
                    "type": "Open Redirect",
                    "severity": "MEDIUM",
                    "method": vector["method"],
                    "param": param,
                    "evidence": f"Redirected externally to Location: {location}",
                    "url": target_desc,
                }
            if resp["status"] == 200 and _BODY_REDIRECT_RE.search(resp.get("body", "")):
                return {
                    "vulnerable": True,
                    "type": "Open Redirect",
                    "severity": "MEDIUM",
                    "method": vector["method"],
                    "param": param,
                    "evidence": "Client-side JS/meta redirect reflected external canary domain",
                    "url": target_desc,
                }
        except Exception:
            continue
    return None


def test_vector_ssrf_inband(session: PersistentSession, vector: dict):
    """Test URL/webhook-like parameters for non-destructive AWS IMDSv1 metadata SSRF."""
    param = vector["param"]
    if not any(k in param.lower() for k in SSRF_PARAM_HINTS):
        return None
    try:
        base_resp, _ = _send_vector(session, vector, "https://ws-ssrf-baseline.invalid/")
        base_body = base_resp.get("body", "")
        if "ami-id" in base_body and "instance-id" in base_body:
            return None
        imds_url = "http://169.254.169.254/latest/meta-data/"
        resp, desc = _send_vector(session, vector, imds_url)
        body = resp.get("body", "")
        if "ami-id" in body and "instance-id" in body:
            return {
                "vulnerable": True,
                "type": "Server-Side Request Forgery (SSRF - Cloud Metadata)",
                "severity": "CRITICAL",
                "method": vector["method"],
                "param": param,
                "evidence": "Response exposed AWS IMDS metadata keys (ami-id, instance-id)",
                "url": desc,
                "confidence": "confirmed",
            }
    except Exception:
        pass
    return None


def _run_oast_dast_checks(session: PersistentSession, vectors: list, oast_client, record_fn, cancel_event=None):
    """Run batch OAST Blind SSRF and Blind XXE checks and correlate async callbacks."""
    if oast_client is None or not oast_client.enabled:
        return 0

    probe_map = {}

    # 1. Blind SSRF (prioritize SSRF-named params first, bounded to 20 vectors)
    ssrf_candidates = [v for v in vectors if any(h in v["param"].lower() for h in SSRF_PARAM_HINTS)]
    other_candidates = [v for v in vectors if v not in ssrf_candidates]
    for vec in (ssrf_candidates + other_candidates)[:20]:
        if cancel_event is not None and cancel_event.is_set():
            break
        desc = f"{vec['method']} {vec['url']} [{vec['param']}]"
        token, cb_url = oast_client.register_probe(
            "Server-Side Request Forgery (Blind OAST)",
            desc,
            meta={"vector": vec, "severity": "HIGH", "type": "Server-Side Request Forgery (Blind OAST)"},
        )
        probe_map[token] = (vec, cb_url)
        try:
            _send_vector(session, vec, cb_url, follow_redirects=False)
        except ScanCancelled:
            raise
        except Exception:
            pass

    # 2. Blind XXE on distinct POST/PUT/PATCH endpoints (bounded to 10 endpoints)
    seen_xxe_urls = set()
    for vec in vectors:
        if cancel_event is not None and cancel_event.is_set():
            break
        if vec["method"] not in ("POST", "PUT", "PATCH"):
            continue
        ep_url = vec["url"]
        if ep_url in seen_xxe_urls:
            continue
        seen_xxe_urls.add(ep_url)
        if len(seen_xxe_urls) > 10:
            break
        token, cb_url = oast_client.register_probe(
            "XML External Entity Injection (Blind XXE)",
            f"{vec['method']} {ep_url}",
            meta={"vector": {**vec, "param": "xml_body"}, "severity": "CRITICAL", "type": "XML External Entity Injection (Blind XXE)"},
        )
        xxe_body = f'<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE ws [<!ENTITY xxe SYSTEM "{cb_url}">]><root>&xxe;</root>'
        probe_map[token] = ({**vec, "param": "xml_body"}, cb_url)
        try:
            session.request(
                vec["method"],
                ep_url,
                headers={"Content-Type": "application/xml", "Accept": "application/xml, */*"},
                body=xxe_body,
                follow_redirects=False,
            )
        except ScanCancelled:
            raise
        except Exception:
            pass

    hits = oast_client.poll_hits(wait_seconds=1.0)
    for hit in hits:
        token = hit.get("token")
        if token not in probe_map:
            continue
        vec, cb_url = probe_map[token]
        meta = hit.get("meta") or {}
        finding = {
            "vulnerable": True,
            "type": meta.get("type", hit.get("kind", "OAST Callback")),
            "severity": meta.get("severity", "HIGH"),
            "method": vec["method"],
            "param": vec["param"],
            "evidence": f"{hit.get('hit_detail')} (callback: {cb_url})",
            "url": vec["url"],
            "confidence": "confirmed",
            "poc_curl": build_curl_reproducer(vec["method"], vec["url"]),
        }
        record_fn(finding, vec)
    return len(probe_map)


def test_vector_sqli_time(session: PersistentSession, vector: dict):
    """Time-based blind SQLi: payload delays the response, confirmed by a re-test.

    A single slow response can be jitter, so we only report when BOTH the initial injection
    and a confirmation injection are slow while a benign request stays fast."""
    try:
        base_resp, base_time, _ = _timed_send(session, vector, "1")
        if base_time > SLEEP_SECONDS * 0.6:
            return None  # baseline already slow → timing signal unreliable
        threshold = max(base_time + SLEEP_SECONDS * 0.6, SLEEP_SECONDS * 0.6)

        for tpl in SQLI_TIME_PAYLOADS:
            payload = tpl.format(s=SLEEP_SECONDS)
            _, elapsed, desc = _timed_send(session, vector, payload)
            if elapsed < threshold:
                continue
            # Confirmation: repeat once; a real injection delays consistently.
            _, confirm, _ = _timed_send(session, vector, payload)
            if confirm >= threshold:
                return {
                    "vulnerable": True,
                    "type": "SQL Injection (Blind Time-Based)",
                    "severity": "CRITICAL",
                    "method": vector["method"],
                    "param": vector["param"],
                    "evidence": f"Response delayed ~{elapsed:.1f}s/{confirm:.1f}s vs baseline {base_time:.1f}s",
                    "url": desc,
                    "confidence": "confirmed",
                }
    except Exception:
        pass
    return None


def test_vector_sqli_boolean(session: PersistentSession, vector: dict):
    """Boolean-based blind SQLi: TRUE vs FALSE conditions yield materially different pages."""
    try:
        true_resp, _ = _send_vector(session, vector, SQLI_BOOL_TRUE)
        false_resp, _ = _send_vector(session, vector, SQLI_BOOL_FALSE)
        if true_resp["status"] >= 500 or false_resp["status"] >= 500:
            return None
        len_true, len_false = len(true_resp["body"]), len(false_resp["body"])
        larger = max(len_true, len_false) or 1
        diff_ratio = abs(len_true - len_false) / larger
        status_differs = true_resp["status"] != false_resp["status"]
        # TRUE should resemble a normal page; FALSE should differ noticeably.
        if (status_differs or diff_ratio >= 0.30) and true_resp["status"] < 400:
            # Confirm the difference is condition-driven, not random, by repeating FALSE.
            false2, _ = _send_vector(session, vector, SQLI_BOOL_FALSE)
            if abs(len(false2["body"]) - len_false) / (max(len_false, 1)) <= 0.1:
                return {
                    "vulnerable": True,
                    "type": "SQL Injection (Blind Boolean-Based)",
                    "severity": "HIGH",
                    "method": vector["method"],
                    "param": vector["param"],
                    "evidence": f"TRUE/FALSE responses differ (status {true_resp['status']}/{false_resp['status']}, "
                                f"len {len_true}/{len_false})",
                    "url": inject_param(vector['url'], vector['param'], SQLI_BOOL_TRUE) if vector['method'] == 'GET' else vector['url'],
                    "confidence": "likely",
                }
    except Exception:
        pass
    return None


def test_vector_ssti(session: PersistentSession, vector: dict):
    """Server-Side Template Injection: arithmetic payload evaluates server-side."""
    try:
        for payload, expected in SSTI_PROBES:
            resp, desc = _send_vector(session, vector, payload)
            if expected in resp["body"] and payload not in resp["body"]:
                # The literal payload is gone but its evaluated result is present → executed.
                return {
                    "vulnerable": True,
                    "type": "Server-Side Template Injection (SSTI)",
                    "severity": "CRITICAL",
                    "method": vector["method"],
                    "param": vector["param"],
                    "evidence": f"Template expression '{payload}' evaluated to '{expected}' in response",
                    "url": desc,
                    "confidence": "confirmed",
                }
    except Exception:
        pass
    return None


def test_vector_cmd_injection(session: PersistentSession, vector: dict):
    """Time-based OS command injection (sleep only, non-destructive, re-confirmed)."""
    try:
        _, base_time, _ = _timed_send(session, vector, "1")
        if base_time > SLEEP_SECONDS * 0.6:
            return None
        threshold = max(base_time + SLEEP_SECONDS * 0.6, SLEEP_SECONDS * 0.6)
        for tpl in CMDI_TIME_PAYLOADS:
            payload = tpl.format(s=SLEEP_SECONDS)
            _, elapsed, desc = _timed_send(session, vector, payload)
            if elapsed < threshold:
                continue
            _, confirm, _ = _timed_send(session, vector, payload)
            if confirm >= threshold:
                return {
                    "vulnerable": True,
                    "type": "OS Command Injection (Time-Based)",
                    "severity": "CRITICAL",
                    "method": vector["method"],
                    "param": vector["param"],
                    "evidence": f"Command delay ~{elapsed:.1f}s/{confirm:.1f}s vs baseline {base_time:.1f}s",
                    "url": desc,
                    "confidence": "confirmed",
                }
    except Exception:
        pass
    return None


# --- Critical-surface checks: file upload / mass assignment / prototype pollution -----
# Safety contract for everything below (authorized, non-destructive auditing only):
# * Vectors come exclusively from data the crawler / OpenAPI / traffic import already
#   discovered; no new crawling or endpoint guessing is performed.
# * Upload probes carry inert plain-text marker content only -- never a webshell or
#   any executable payload. A dangerous-looking *filename extension* is tested, the
#   file body is always harmless text, and execution is never claimed.
# * Mass-assignment probes add one unique benign marker field. Privilege-like fields
#   found in a schema are reported, never set: they are stripped from probe bodies.
# * Prototype-pollution probes use a unique throwaway key and require a differential
#   on a freshly-created object; a best-effort null-overwrite cleanup follows a hit.
# * Every checker is bounded (vector caps below, a handful of requests each),
#   re-confirms its differential, and dedupes via the pipeline record() key
#   (type, method, path, param) like the existing DAST checks.
UPLOAD_VECTOR_LIMIT = 6
JSON_WRITE_VECTOR_LIMIT = 8
# Dangerous-looking extensions tested with inert text content, in order. The
# double-extension variant covers legacy handlers that dispatch on a middle suffix.
UPLOAD_DANGEROUS_EXTENSIONS = (".php", ".phtml", ".php.txt")
_UPLOAD_REJECT_RE = re.compile(
    r"(invalid file|file type not allowed|extension not allowed|unsupported (?:file|media) type"
    r"|file (?:is )?not allowed|not an allowed|disallowed|forbidden file|upload rejected)",
    re.I,
)
# Schema field names that suggest privilege/ownership binding. Presence raises the
# stakes of a proven mass assignment; the fields themselves are never probed.
PRIVILEGE_FIELD_HINTS = (
    "is_admin", "isadmin", "admin", "role", "roles", "is_staff", "is_superuser",
    "superuser", "permission", "permissions", "privilege", "is_verified", "verified",
    "account_type", "user_type", "balance", "credits", "is_premium", "plan",
)
_JSON_WRITE_PATH_HINTS = ("profile", "user", "account", "settings", "admin", "register", "signup")


def _marker(prefix: str) -> str:
    """Unique inert marker token for one probe (never token-shaped)."""
    return prefix + uuid.uuid4().hex[:12]


def _is_success_status(status) -> bool:
    return isinstance(status, int) and 200 <= status < 300


def _parse_json_body(resp):
    """Best-effort JSON object parse of a response body; None when not a JSON object."""
    body = (resp or {}).get("body", "") or ""
    if not body.lstrip().startswith("{"):
        return None
    try:
        obj = json.loads(body)
    except Exception:
        return None
    return obj if isinstance(obj, dict) else None


def _json_pair_present(obj, key, value, _skip_keys=()) -> bool:
    """True when key==value appears anywhere in nested JSON (skipping named subtrees)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in _skip_keys:
                continue
            if k == key and v == value:
                return True
            if _json_pair_present(v, key, value, _skip_keys):
                return True
    elif isinstance(obj, list):
        return any(_json_pair_present(item, key, value, _skip_keys) for item in obj)
    return False


def _is_verbatim_echo(request_obj, response_obj) -> bool:
    """True when the response is just the request JSON reflected back unchanged.

    Echo/debug endpoints reflect any field, so an echoed marker proves nothing
    about storage or binding; such responses must not produce findings."""
    return isinstance(response_obj, dict) and response_obj == request_obj


def _send_json(session, method: str, url: str, obj: dict):
    """Send one JSON write probe; redirects are not followed so Location is visible."""
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    return session.request(method, url, headers=headers, body=json.dumps(obj),
                           follow_redirects=False)


def _same_host_url(base_url: str, candidate: str) -> str:
    """Resolve candidate against base_url; return it only when same scheme+host.

    Server-supplied URLs are fetched for verification only on the audited host,
    so a hostile/odd response can never turn the checker into an SSRF client."""
    if not candidate or not isinstance(candidate, str):
        return ""
    resolved = urljoin(base_url, candidate.strip())
    base, cand = urlparse(base_url), urlparse(resolved)
    if cand.scheme not in ("http", "https") or cand.netloc != base.netloc:
        return ""
    return resolved


def _resource_url_from_response(base_url: str, resp) -> str:
    """Extract a same-host resource URL the server itself returned (Location/JSON)."""
    location = (resp.get("headers_lower") or {}).get("location", "")
    resolved = _same_host_url(base_url, location)
    if resolved:
        return resolved
    obj = _parse_json_body(resp)
    if obj:
        for key in ("url", "self", "href", "location", "download_url", "file_url", "path"):
            val = obj.get(key)
            if isinstance(val, str) and val:
                resolved = _same_host_url(base_url, val)
                if resolved:
                    return resolved
    return ""


def _multipart_body(fields: dict, file_field: str, filename: str, content: str):
    """Build a multipart/form-data body carrying one inert text file part."""
    boundary = "----WebSentinel" + uuid.uuid4().hex[:16]
    chunks = []
    for name, value in (fields or {}).items():
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        )
    chunks.append(
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; "
        f"filename=\"{filename}\"\r\nContent-Type: text/plain\r\n\r\n{content}\r\n"
    )
    chunks.append(f"--{boundary}--\r\n")
    return "".join(chunks), boundary


def _send_upload(session, vector: dict, filename: str, content: str):
    body, boundary = _multipart_body(vector.get("sibling_fields") or {},
                                     vector["param"], filename, content)
    headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
    resp = session.request(vector["method"], vector["url"], headers=headers, body=body,
                           follow_redirects=False)
    return resp, body, headers


def _upload_accepted(resp) -> bool:
    """Acceptance signal: 2xx (or a non-error redirect) without rejection wording."""
    status = resp.get("status", 0)
    body = resp.get("body", "") or ""
    if status in (403, 406) or _UPLOAD_REJECT_RE.search(body):
        return False
    if _is_success_status(status):
        return True
    if status in (301, 302, 303, 307, 308):
        loc = (resp.get("headers_lower") or {}).get("location", "").lower()
        return not any(word in loc for word in ("error", "invalid", "reject", "fail"))
    return False


def _fetch_public_marker(session, vector: dict, resp, filename: str, marker: str) -> str:
    """Fetch server-returned same-host file URLs (bounded) looking for the marker.

    Only URLs the server itself disclosed are requested -- no path guessing."""
    candidates = []
    location = (resp.get("headers_lower") or {}).get("location", "")
    if location:
        candidates.append(location)
    obj = _parse_json_body(resp)
    if obj:
        stack = [obj]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                for k, v in cur.items():
                    if isinstance(v, str) and k.lower() in (
                            "url", "path", "location", "href", "src", "file", "filename",
                            "download_url", "file_url"):
                        candidates.append(v)
                    elif isinstance(v, (dict, list)):
                        stack.append(v)
            elif isinstance(cur, list):
                stack.extend(cur)
    body = resp.get("body", "") or ""
    candidates.extend(re.findall(r"""(?:href|src)\s*=\s*["']([^"']+)["']""", body, re.I))

    seen = set()
    # Prefer candidates that reference our marker filename; cap verification fetches.
    ordered = sorted(candidates, key=lambda c: 0 if marker in str(c) else 1)
    for cand in ordered:
        resolved = _same_host_url(vector["url"], cand)
        if not resolved or resolved in seen:
            continue
        seen.add(resolved)
        if len(seen) > 3:
            break
        if urlparse(resolved).path == urlparse(vector["url"]).path and marker not in resolved:
            continue  # redirect back to the form itself proves nothing
        try:
            fetched = session.request("GET", resolved, follow_redirects=True)
        except ScanCancelled:
            raise
        except Exception:
            continue
        if _is_success_status(fetched.get("status")) and marker in (fetched.get("body") or ""):
            return resolved
    return ""


def test_vector_file_upload(session: PersistentSession, vector: dict):
    """Test a discovered upload form/endpoint for dangerous-extension acceptance.

    Safety: the uploaded content is always inert plain text carrying a unique
    marker; only the filename extension looks dangerous. No webshell, script, or
    executable content is ever sent, and code execution is never claimed.

    Severity policy (honest to the evidence):
    * accepted + marker publicly fetchable at a server-returned URL
      -> HIGH / confirmed (stored & reachable; execution still unproven)
    * accepted + stored filename/marker echoed, re-confirmed with a fresh marker
      -> HIGH / firm
    * accepted on status alone, re-confirmed -> HIGH / tentative
    A rejected dangerous extension (or a WAF block) yields no finding."""
    marker = _marker("wsupl")
    content = f"Web-Sentinel inert upload marker {marker}\n"
    try:
        control_resp, _b, _h = _send_upload(session, vector, f"{marker}.txt", content)
        control_accepted = _upload_accepted(control_resp)

        for ext in UPLOAD_DANGEROUS_EXTENSIONS:
            filename = f"{marker}{ext}"
            resp, probe_body, probe_headers = _send_upload(session, vector, filename, content)
            if not _upload_accepted(resp):
                continue

            public_url = _fetch_public_marker(session, vector, resp, filename, marker)
            if public_url:
                return {
                    "vulnerable": True,
                    "type": "Unrestricted File Upload (Dangerous Extension Accepted)",
                    "severity": "HIGH",
                    "confidence": "confirmed",
                    "method": vector["method"],
                    "param": vector["param"],
                    "evidence": (
                        f"Inert text file '{filename}' was accepted and its marker is publicly "
                        f"fetchable at {public_url}; content was plain text, so code execution "
                        f"was not tested or proven"
                    ),
                    "evidence_snippet": filename,
                    "url": vector["url"],
                    "location": urlparse(vector["url"]).path or "/",
                    "cwe": "CWE-434",
                    "poc_curl": build_curl_reproducer(vector["method"], vector["url"],
                                                      headers=probe_headers, body=probe_body),
                }

            # Re-confirm with a fresh marker so a one-off/generic 200 cannot report.
            marker2 = _marker("wsupl")
            filename2 = f"{marker2}{ext}"
            content2 = f"Web-Sentinel inert upload marker {marker2}\n"
            resp2, _b2, _h2 = _send_upload(session, vector, filename2, content2)
            if not _upload_accepted(resp2):
                return None  # inconsistent acceptance -- suppress
            stored_ref = (filename in (resp.get("body") or "")
                          or filename2 in (resp2.get("body") or ""))
            return {
                "vulnerable": True,
                "type": "Unrestricted File Upload (Dangerous Extension Accepted)",
                "severity": "HIGH",
                "confidence": "firm" if stored_ref else "tentative",
                "method": vector["method"],
                "param": vector["param"],
                "evidence": (
                    f"Inert text files with dangerous extension '{ext}' were accepted twice "
                    f"(fresh markers, control .txt {'accepted' if control_accepted else 'rejected'}"
                    f"{', stored filename echoed' if stored_ref else ''}); public access and "
                    f"code execution were not proven"
                ),
                "evidence_snippet": filename,
                "url": vector["url"],
                "location": urlparse(vector["url"]).path or "/",
                "cwe": "CWE-434",
                "poc_curl": build_curl_reproducer(vector["method"], vector["url"],
                                                  headers=probe_headers, body=probe_body),
            }
    except ScanCancelled:
        raise
    except Exception:
        pass
    return None


def _privilege_fields(known_fields) -> list:
    """Privilege-like field names present in a discovered write schema (never probed)."""
    found = []
    for name in known_fields or []:
        low = str(name).lower()
        tokens = set(re.split(r"[^a-z0-9]+", low))
        if any(hint == low or hint in tokens for hint in PRIVILEGE_FIELD_HINTS):
            found.append(str(name))
    return sorted(set(found))


def _sanitized_base_body(vector: dict) -> dict:
    """Base JSON body with privilege-like and prototype keys stripped.

    Schema sample values for e.g. ``is_admin`` must never be sent back, even at
    their sample value: these probes only ever add a benign marker field."""
    base = dict(vector.get("base_body") or vector.get("sibling_fields") or {})
    for key in list(base.keys()):
        low = str(key).lower()
        if key in ("__proto__", "constructor", "prototype") or _privilege_fields([key]):
            base.pop(key, None)
    return base


def test_vector_mass_assignment(session: PersistentSession, vector: dict):
    """Test a discovered JSON write endpoint for mass assignment (API3/BOPLA).

    Safety: the only added field is a unique benign marker (``ws_mass_marker_*``)
    with a throwaway string value. Privilege-like schema fields are stripped from
    every probe body and are never set, so no real privilege can change. When the
    schema exposes such fields but the marker is not bound, only a LOW/tentative
    schema observation is reported.

    Evidence required: the marker pair must appear in the probe response (but not
    the baseline, and not as a verbatim echo of the request) and re-confirm with a
    fresh marker; persistence is verified by re-fetching the server-returned
    resource URL when one is disclosed. PUT/PATCH probes are reverted best-effort
    by nulling the marker field afterwards."""
    method, url = vector["method"], vector["url"]
    base = _sanitized_base_body(vector)
    privilege = _privilege_fields(vector.get("known_fields"))
    marker_field = "ws_mass_marker_" + uuid.uuid4().hex[:8]
    marker_value = _marker("wsma")
    try:
        baseline = _send_json(session, method, url, base)
        baseline_obj = _parse_json_body(baseline)
        if _json_pair_present(baseline_obj, marker_field, marker_value):
            return None  # marker pre-exists: signal cannot be causal

        probe_obj = dict(base)
        probe_obj[marker_field] = marker_value
        probe = _send_json(session, method, url, probe_obj)
        probe_json = _parse_json_body(probe)
        in_response = _json_pair_present(probe_json, marker_field, marker_value)
        echo_only = in_response and _is_verbatim_echo(probe_obj, probe_json)

        persisted = False
        resource_url = _resource_url_from_response(url, probe)
        if resource_url and not echo_only:
            try:
                fetched = session.request("GET", resource_url, follow_redirects=True)
                persisted = _json_pair_present(_parse_json_body(fetched),
                                               marker_field, marker_value)
            except ScanCancelled:
                raise
            except Exception:
                persisted = False

        observed = (in_response and not echo_only) or persisted
        if not observed:
            if privilege and _is_success_status(baseline.get("status")):
                return {
                    "vulnerable": True,
                    "type": "Mass Assignment (Privilege Fields in Write Schema)",
                    "severity": "LOW",
                    "confidence": "tentative",
                    "method": method,
                    "param": privilege[0],
                    "evidence": (
                        f"Write schema exposes privilege-like field(s) {', '.join(privilege)}; "
                        f"they were deliberately not probed and a benign marker field was not "
                        f"bound, so bindability is unproven"
                    ),
                    "url": url,
                    "location": urlparse(url).path or "/",
                    "cwe": "CWE-915",
                    "poc_curl": build_curl_reproducer(
                        method, url, headers={"Content-Type": "application/json"},
                        body=json.dumps(base)),
                }
            return None

        # Re-confirm the differential with a fresh marker value.
        marker_value2 = _marker("wsma")
        probe2_obj = dict(base)
        probe2_obj[marker_field] = marker_value2
        probe2 = _send_json(session, method, url, probe2_obj)
        probe2_json = _parse_json_body(probe2)
        reconfirmed = (_json_pair_present(probe2_json, marker_field, marker_value2)
                       and not _is_verbatim_echo(probe2_obj, probe2_json))
        if not reconfirmed and not persisted:
            return None

        cleanup_note = ""
        if method in ("PUT", "PATCH"):
            try:
                revert = dict(base)
                revert[marker_field] = None
                _send_json(session, method, url, revert)
                cleanup_note = "; marker field nulled afterwards (best-effort revert)"
            except ScanCancelled:
                raise
            except Exception:
                cleanup_note = "; marker revert attempt failed"

        return {
            "vulnerable": True,
            "type": "Mass Assignment (Unrestricted Field Binding)",
            "severity": "HIGH" if privilege else "MEDIUM",
            "confidence": "confirmed" if persisted else "firm",
            "method": method,
            "param": marker_field,
            "evidence": (
                f"Benign marker field '{marker_field}' absent from baseline was bound and "
                f"{'persisted on re-fetch of ' + resource_url if persisted else 'returned in the response'}"
                f", re-confirmed with a fresh marker"
                + (f"; privilege-like schema field(s) {', '.join(privilege)} were present but "
                   f"deliberately not modified" if privilege else "")
                + cleanup_note
            ),
            "evidence_snippet": f"{marker_field}={marker_value}",
            "url": url,
            "location": urlparse(url).path or "/",
            "cwe": "CWE-915",
            "poc_curl": build_curl_reproducer(
                method, url, headers={"Content-Type": "application/json"},
                body=json.dumps(probe_obj)),
        }
    except ScanCancelled:
        raise
    except Exception:
        pass
    return None


def test_vector_prototype_pollution(session: PersistentSession, vector: dict):
    """Test a discovered JSON write endpoint for prototype pollution.

    Safety: probes merge one unique throwaway key (``ws_pp_*``) via ``__proto__``
    and, if needed, ``constructor.prototype``. The key is inert and namespaced so
    it cannot collide with application state; after a hit a best-effort
    null-overwrite cleanup is sent.

    Evidence required: the marker pair must surface on a *fresh* object created by
    a subsequent clean request (confirmed), or flattened outside the injected
    subtree in a non-echo probe response (firm). A verbatim echo of the probe, or
    no differential at all, yields no finding."""
    method, url = vector["method"], vector["url"]
    base = _sanitized_base_body(vector)
    variants = ("__proto__", "constructor.prototype")
    try:
        baseline = _send_json(session, method, url, base)
        if not _is_success_status(baseline.get("status")):
            return None  # write path not usable; differential would be meaningless

        for variant in variants:
            marker_key = "ws_pp_" + uuid.uuid4().hex[:8]
            marker_value = _marker("wspp")
            probe_obj = dict(base)
            if variant == "__proto__":
                probe_obj["__proto__"] = {marker_key: marker_value}
            else:
                probe_obj["constructor"] = {"prototype": {marker_key: marker_value}}
            probe = _send_json(session, method, url, probe_obj)
            probe_json = _parse_json_body(probe)

            # Fresh-object differential: a clean write must not carry the marker
            # unless shared prototype/object state was polluted. The marker must
            # surface OUTSIDE a __proto__/constructor subtree: an endpoint that
            # merely persists and returns the submitted JSON (mass assignment)
            # is not prototype pollution.
            fresh = _send_json(session, method, url, base)
            fresh_json = _parse_json_body(fresh)
            polluted_fresh = _json_pair_present(
                fresh_json, marker_key, marker_value,
                _skip_keys=("__proto__", "constructor"))
            flattened = (
                _json_pair_present(probe_json, marker_key, marker_value,
                                   _skip_keys=("__proto__", "constructor"))
                and not _is_verbatim_echo(probe_obj, probe_json)
            )
            if not polluted_fresh and not flattened:
                continue

            # Best-effort cleanup: overwrite the polluted key with null.
            cleanup_obj = dict(base)
            if variant == "__proto__":
                cleanup_obj["__proto__"] = {marker_key: None}
            else:
                cleanup_obj["constructor"] = {"prototype": {marker_key: None}}
            try:
                _send_json(session, method, url, cleanup_obj)
            except ScanCancelled:
                raise
            except Exception:
                pass

            return {
                "vulnerable": True,
                "type": "Prototype Pollution (JSON)",
                "severity": "HIGH",
                "confidence": "confirmed" if polluted_fresh else "firm",
                "method": method,
                "param": variant,
                "evidence": (
                    f"Marker '{marker_key}' injected via {variant} "
                    + ("appeared on a subsequent clean request's fresh object, proving "
                       "shared-state pollution" if polluted_fresh else
                       "was flattened outside the injected subtree in the probe response")
                    + "; unique inert key, null-overwrite cleanup attempted"
                ),
                "evidence_snippet": f"{marker_key}={marker_value}",
                "url": url,
                "location": urlparse(url).path or "/",
                "cwe": "CWE-1321",
                "poc_curl": build_curl_reproducer(
                    method, url, headers={"Content-Type": "application/json"},
                    body=json.dumps(probe_obj)),
            }
    except ScanCancelled:
        raise
    except Exception:
        pass
    return None


def _build_upload_vectors(discovered_forms: list = None, api_vectors: list = None) -> list:
    """Derive bounded upload vectors from already-discovered forms/API vectors.

    A form qualifies when it is POST and either declares multipart encoding or
    contains a file input; the file field name must be known (never guessed)."""
    vectors = []
    seen = set()

    def add(method, url, param, siblings):
        key = (method.upper(), urlparse(url).path or "/", param)
        if key not in seen and len(vectors) < UPLOAD_VECTOR_LIMIT:
            seen.add(key)
            vectors.append({"method": method.upper(), "url": url, "param": param,
                            "sibling_fields": siblings or {}, "content_type": "multipart"})

    for form in (discovered_forms or [])[:30]:
        if str(form.get("method", "GET")).upper() != "POST":
            continue
        inputs = form.get("inputs") or []
        file_inputs = [i for i in inputs if str(i.get("type", "")).lower() == "file" and i.get("name")]
        # Qualifies via a known file field; multipart enctype alone is not
        # enough because the field name would have to be guessed.
        if not file_inputs:
            continue
        siblings = {i["name"]: "test" for i in inputs
                    if i.get("name") and str(i.get("type", "")).lower() != "file"}
        for inp in file_inputs:
            add("POST", form.get("action") or "", inp["name"], siblings)

    for av in (api_vectors or [])[:100]:
        ctype = str(av.get("content_type") or av.get("kind") or "").lower()
        if "multipart" in ctype and av.get("url") and av.get("param"):
            add(av.get("method", "POST"), av["url"], av["param"],
                av.get("sibling_fields") or av.get("json_template") or {})
    return [v for v in vectors if v["url"]]


def _build_json_write_vectors(api_vectors: list = None, vectors: list = None) -> list:
    """Group discovered JSON write vectors (POST/PUT/PATCH) per endpoint, bounded.

    Sources are the OpenAPI / SPA / traffic-import vectors already collected;
    endpoints whose schema mentions privilege-like or account-like fields are
    prioritised so the bounded budget is spent where impact would be highest."""
    grouped = {}
    order = []
    sources = list(api_vectors or [])[:100] + list(vectors or [])
    for av in sources:
        method = str(av.get("method", "")).upper()
        ctype = str(av.get("content_type") or av.get("kind") or "").lower()
        if method not in ("POST", "PUT", "PATCH") or ctype != "json" or not av.get("url"):
            continue
        key = (method, urlparse(av["url"]).path or "/")
        entry = grouped.get(key)
        if entry is None:
            entry = {"method": method, "url": av["url"], "param": "json_body",
                     "base_body": {}, "known_fields": [], "content_type": "json",
                     "_order": len(order)}
            grouped[key] = entry
            order.append(key)
        base = av.get("sibling_fields") or av.get("json_template") or {}
        for k, v in base.items():
            entry["base_body"].setdefault(k, v)
            if k not in entry["known_fields"]:
                entry["known_fields"].append(k)
        param = av.get("param")
        if param and param not in entry["known_fields"]:
            entry["known_fields"].append(param)

    def priority(entry):
        privilege = 1 if _privilege_fields(entry["known_fields"]) else 0
        path_hint = 1 if any(h in urlparse(entry["url"]).path.lower()
                             for h in _JSON_WRITE_PATH_HINTS) else 0
        return (-privilege, -path_hint, entry["_order"])

    ranked = sorted(grouped.values(), key=priority)[:JSON_WRITE_VECTOR_LIMIT]
    for entry in ranked:
        entry.pop("_order", None)
    return ranked


def _build_audit_vectors(
    target_url: str,
    discovered_params: list = None,
    discovered_endpoints: list = None,
    discovered_forms: list = None,
    extra_urls: list = None,
    api_vectors: list = None,
) -> list:
    """Build deduplicated list of (method, url, param, sibling_fields, content_type) audit vectors."""
    vectors = []
    seen = set()

    def add_vector(method: str, url: str, param: str, siblings: dict = None, content_type: str = "form"):
        parsed = urlparse(url)
        key = (method.upper(), parsed.path or "/", param, content_type)
        if key not in seen:
            seen.add(key)
            vectors.append({
                "method": method.upper(),
                "url": url,
                "param": param,
                "sibling_fields": siblings or {},
                "content_type": content_type,
            })

    # 0. Structured API vectors discovered from OpenAPI / Swagger schemas
    #    (traffic-import vectors carry kind/json_template instead of
    #    content_type/sibling_fields; multipart vectors belong to the upload
    #    checker and are not probed as generic form fields)
    for av in list(api_vectors or [])[:40]:
        ctype = str(av.get("content_type") or av.get("kind") or "json").lower()
        if av.get("url") and av.get("param") and "multipart" not in ctype:
            add_vector(
                av.get("method", "POST"),
                av["url"],
                av["param"],
                siblings=av.get("sibling_fields") or av.get("json_template") or {},
                content_type=ctype,
            )

    # 1. Real parameterized endpoints discovered by crawler (+ historical URLs from Wayback)
    for ep in list(discovered_endpoints or [])[:20] + list(extra_urls or [])[:40]:
        qs = parse_qs(urlparse(ep).query, keep_blank_values=True)
        for param in qs:
            add_vector("GET", ep, param)

    # 2. Real HTML forms discovered by crawler (GET & POST). File inputs are
    #    excluded here: they are exercised only by the inert-marker upload
    #    checker, not by generic urlencoded injection probes.
    for form in (discovered_forms or [])[:15]:
        action = form.get("action") or target_url
        method = form.get("method", "GET").upper()
        inputs = form.get("inputs", [])
        siblings = {inp["name"]: "test" for inp in inputs
                    if inp.get("name") and str(inp.get("type", "")).lower() != "file"}
        for inp in inputs:
            name = inp.get("name")
            if name and str(inp.get("type", "")).lower() != "file":
                add_vector(method, action, name, siblings=siblings)

    # 3. Fallback / standalone parameters on root target_url
    covered_params = {v["param"] for v in vectors}
    for param in (discovered_params or []):
        if param not in covered_params:
            add_vector("GET", target_url, param)

    # Only probe generic root parameters when no real vectors were found by crawler/API
    if not vectors:
        default_test_params = ["id", "q", "search", "page", "file", "url", "user", "redirect", "view"]
        for param in default_test_params:
            add_vector("GET", target_url, param)

    return vectors


# Fast, single-request-ish checks run on every vector.
FAST_CHECKS = (
    test_vector_sqli, test_vector_xss, test_vector_lfi, test_vector_open_redirect,
    test_vector_sqli_boolean, test_vector_ssti,
)
# Time-based checks are slow (each sleeps the backend) and re-confirm, so they run only
# on a capped number of distinct vectors unless disabled.
BLIND_CHECKS = (test_vector_sqli_time, test_vector_cmd_injection)


def run_dast_audit(
    target_url: str,
    discovered_params: list = None,
    discovered_endpoints: list = None,
    discovered_forms: list = None,
    extra_urls: list = None,
    api_vectors: list = None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    threads: int = 8,
    enable_blind: bool = True,
    blind_vector_limit: int = 12,
    oast_client=None,
    cancel_event=None,
):
    """Main runner for DAST active vulnerability audit across discovered endpoints, forms & JSON APIs.

    Fast checks run concurrently via ScanThreadPool; timing-sensitive blind checks stay
    sequential on a bounded set of vectors so latency measurements remain accurate."""
    target_url = normalize_url(target_url)
    print_info(f"Initiating Active DAST Injection Audit on: {Colors.BOLD}{target_url}{Colors.RESET}")

    vectors = _build_audit_vectors(
        target_url,
        discovered_params,
        discovered_endpoints,
        discovered_forms,
        extra_urls,
        api_vectors=api_vectors,
    )
    # High-value critical-surface vectors derived from the same discovered data
    # (bounded; see UPLOAD_VECTOR_LIMIT / JSON_WRITE_VECTOR_LIMIT).
    upload_vectors = _build_upload_vectors(discovered_forms, api_vectors)
    json_write_vectors = _build_json_write_vectors(api_vectors, vectors)
    types_label = ("SQLi (error/boolean/time), XSS, LFI, Open Redirect, SSTI, SSRF, "
                   "Command Injection, File Upload, Mass Assignment, Prototype Pollution")
    if oast_client is not None and oast_client.enabled:
        types_label += ", OAST Blind SSRF/XXE"
    print_info(f"Testing {len(vectors)} parameter vectors across {types_label}...")
    if upload_vectors or json_write_vectors:
        print_info(f"Critical-surface vectors: {len(upload_vectors)} upload, "
                   f"{len(json_write_vectors)} JSON write (bounded, sequential).")

    findings = []
    found_keys = set()  # (type, method, path, param) dedup per endpoint
    rec_lock = threading.Lock()

    def record(res, vector):
        v_path = urlparse(vector["url"]).path or "/"
        res.setdefault("location", v_path)
        key = (res["type"], res["method"], v_path, res["param"])
        if "poc_curl" not in res:
            if res.get("method") == "GET" and str(res.get("url", "")).startswith(("http://", "https://")):
                res["poc_curl"] = build_curl_reproducer("GET", res["url"])
            else:
                res["poc_curl"] = build_curl_reproducer(vector["method"], vector["url"])
        with rec_lock:
            if key in found_keys:
                return
            found_keys.add(key)
            findings.append(res)
        sev = res["severity"]
        msg = f"[{sev}] {res['type']} ({res['method']} param '{res['param']}') -> {res['url']}"
        (print_danger if sev == "CRITICAL" else print_warning)(msg)

    blind_budget = blind_vector_limit if enable_blind else 0
    blind_seen_keys = set()

    with managed_session(session, timeout=max(timeout, SLEEP_SECONDS + 3), proxy_url=proxy,
                         cancel_event=cancel_event) as sess:
        # Phase 0: Critical-surface checks first, sequentially and bounded.
        # Upload / JSON-write probes create marker state and compare baseline
        # vs probe differentials, so they must not race each other or the
        # concurrent phase; timing checks below likewise stay sequential.
        for vec in upload_vectors:
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                res = test_vector_file_upload(sess, vec)
                if res:
                    record(res, vec)
            except ScanCancelled:
                break
            except Exception:
                continue
        for vec in json_write_vectors:
            if cancel_event is not None and cancel_event.is_set():
                break
            for check_fn in (test_vector_mass_assignment, test_vector_prototype_pollution):
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    res = check_fn(sess, vec)
                    if res:
                        record(res, vec)
                except ScanCancelled:
                    break
                except Exception:
                    continue

        # Phase 1: Concurrent fast checks across all vectors
        def _run_fast_vector(vec):
            hits = []
            waf_blocks = 0
            for check_fn in FAST_CHECKS:
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    res = check_fn(sess, vec)
                    if res:
                        if res.get("_waf_blocked"):
                            waf_blocks += 1
                            if waf_blocks >= 2:
                                break
                            continue
                        hits.append(res)
                except ScanCancelled:
                    break
            return vec, hits

        fast_workers = max(1, min(int(threads or 1), 8, max(1, len(vectors))))
        with ScanThreadPool(max_workers=fast_workers, cancel_event=cancel_event) as pool:
            futures = [pool.submit(_run_fast_vector, v) for v in vectors]
            for fut in as_completed(futures):
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    item = fut.result()
                except ScanCancelled:
                    break
                if not item:
                    continue
                vec, hits = item
                for h in hits:
                    record(h, vec)

        # Phase 2: Sequential timing-isolated blind checks & bounded SSRF IMDS probe
        ssrf_budget = 10
        for vector in vectors:
            if cancel_event is not None and cancel_event.is_set():
                break
            if ssrf_budget <= 0:
                break
            if any(h in vector["param"].lower() for h in SSRF_PARAM_HINTS):
                ssrf_budget -= 1
                try:
                    res = test_vector_ssrf_inband(sess, vector)
                    if res:
                        record(res, vector)
                except ScanCancelled:
                    break

        if blind_budget > 0:
            for vector in vectors:
                if cancel_event is not None and cancel_event.is_set():
                    break
                bkey = (urlparse(vector["url"]).path or "/", vector["param"])
                if blind_budget <= 0 or bkey in blind_seen_keys:
                    continue
                blind_seen_keys.add(bkey)
                blind_budget -= 1
                for check_fn in BLIND_CHECKS:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    try:
                        res = check_fn(sess, vector)
                        if res:
                            record(res, vector)
                    except ScanCancelled:
                        break

        # Phase 3: Out-of-Band (OAST) Blind SSRF & Blind XXE when OAST listener/server active
        if oast_client is not None and oast_client.enabled:
            _run_oast_dast_checks(sess, vectors, oast_client, record, cancel_event=cancel_event)

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda x: sev_order.get(x["severity"], 4))

    print("\n")
    if findings:
        print_danger(f"DAST Audit identified {len(findings)} active vulnerabilities:")
        rows = [[f["severity"], f["method"], f["type"], f["param"], f["evidence"][:42]] for f in findings]
        print_table(["Severity", "Method", "Vulnerability Type", "Parameter", "Evidence"], rows)
    else:
        print_success("No direct reflection, redirect, traversal, SQL/template/command anomalies observed.")

    return {
        "vectors_tested": len(vectors),
        "upload_vectors_tested": len(upload_vectors),
        "json_write_vectors_tested": len(json_write_vectors),
        "blind_tested": len(blind_seen_keys),
        "parameters_tested": sorted({v["param"] for v in vectors}),
        "total_vulnerabilities": len(findings),
        "findings": findings,
    }
