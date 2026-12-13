"""
Authentication, JWT Hygiene, Active JWT Attack & Access-Control Differential Audit (Module 12).
Pure Python standard library.

Covers:
1. Passive JWT Hygiene Audit (alg:none, missing/expired/long exp, sensitive claims, jwk/jku/x5u headers)
2. Active JWT Signature Verification Proof (`alg:none` forgery & tampered-signature replay
   against confirmed auth-enforcing endpoints)
3. Access-Control Differential Audit & BFLA (OWASP API1 / API5 / A01):
   Replays protected & OpenAPI GET endpoints (and optional write methods via `--authz-write-probes`)
   under primary vs secondary/unauthenticated sessions
4. Cross-Account BOLA / IDOR Audit (OWASP API1:2023):
   Harvests concrete object IDs from OpenAPI templates, JSON collections & crawled URLs, confirms
   endpoints enforce auth unauthenticated, and verifies whether a secondary user can access them
"""

import base64
import json
import re
import time
import uuid
from difflib import SequenceMatcher
from urllib.parse import urljoin, urlparse

from core.auth import authenticate_session, extract_bearer_or_jwt_tokens
from core.concurrency import ScanCancelled
from core.baseline import normalize_dynamic_body
from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, build_curl_reproducer, managed_session, normalize_url
from core.ui import Colors, print_danger, print_info, print_success, print_table, print_warning

SENSITIVE_JWT_CLAIMS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "private_key", "ssn", "credit_card", "card_number", "cvv",
}

PROTECTED_PATH_HINTS = (
    "/api/", "/v1/", "/v2/", "/v3/", "/admin", "/account", "/profile",
    "/user", "/users", "/order", "/orders", "/invoice", "/billing",
    "/settings", "/dashboard", "/internal", "/private", "/me",
)

_ID_SEGMENT_RE = re.compile(
    r"/(\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$|\?)",
    re.I,
)
_ID_QUERY_RE = re.compile(
    r"(?:^|&)(id|user_id|order_id|account_id|invoice_id|doc_id|item_id)=([^&]+)",
    re.I,
)
_ID_JSON_KEYS = ("id", "order_id", "user_id", "account_id", "invoice_id", "item_id", "uuid")

# --- v5.7.0 Phase 2: GraphQL AuthZ & CSRF constants ---
_GQL_SENSITIVE_FIELDS = (
    "me", "viewer", "currentuser", "myprofile", "myaccount", "myorders",
    "account", "accounts", "profile", "user", "users", "admin", "orders",
    "order", "invoice", "invoices", "billing", "payment", "payments",
    "secret", "secrets", "apikey", "token", "settings", "private", "internal",
)
_GQL_AUTH_ERROR_HINTS = (
    "unauthorized", "unauthenticated", "forbidden", "not authenticated",
    "not authorized", "permission denied", "access denied", "must be logged",
    "login required", "requires authentication",
)
_GQL_SUBFIELD_HINTS = ("subfield", "must have a selection", "selection of subfields", "sub selection")
_GQL_ARG_HINTS = ("argument", "required type", "expected type", "is required")

_CSRF_SAFE_PATH_HINTS = (
    "login", "logout", "register", "signup", "signin", "sign-in",
    "token", "oauth", "sso", "password/reset", "forgot",
)
_CSRF_SESSION_COOKIE_HINTS = ("session", "sess", "sid", "auth", "token", "jwt", "login")
_CSRF_TOKEN_COOKIE_HINTS = ("csrf", "xsrf", "_token", "antiforgery", "requestverification")
_CSRF_CROSS_ORIGIN = "https://ws-csrf-probe.invalid"


def _b64url_encode_json(obj: dict) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode_json(segment: str):
    padded = segment + "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    return json.loads(raw.decode("utf-8", errors="replace"))


def audit_jwt_token(token: str, source: str = "Header", now_ts: float = None) -> list:
    """Inspect a JWT token passively for defensive configuration & claim hygiene issues."""
    findings = []
    parts = str(token or "").strip().split(".")
    if len(parts) != 3:
        return findings

    try:
        header = _b64url_decode_json(parts[0])
        payload = _b64url_decode_json(parts[1])
    except Exception:
        return findings

    if not isinstance(header, dict) or not isinstance(payload, dict):
        return findings

    alg = str(header.get("alg", "")).strip()
    if alg.lower() == "none" or not alg:
        findings.append({
            "name": "Insecure JWT Algorithm ('none' or Missing)",
            "severity": "CRITICAL",
            "location": source,
            "confidence": "confirmed",
            "evidence": f"JWT header declares alg='{alg or 'empty'}'; tokens without cryptographic signature can be forged.",
        })

    risky_hdr_keys = [k for k in ("jwk", "jku", "x5u") if header.get(k)]
    if risky_hdr_keys:
        findings.append({
            "name": "JWT Header Contains Untrusted Key Reference (jwk/jku/x5u)",
            "severity": "HIGH",
            "location": source,
            "confidence": "confirmed",
            "evidence": (
                f"JWT header embeds/references key parameter(s): {', '.join(risky_hdr_keys)}; "
                "ensure server ignores header-supplied keys and enforces a trusted key store."
            ),
        })

    ref_now = now_ts if now_ts is not None else time.time()
    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        findings.append({
            "name": "JWT Missing Expiration Claim ('exp')",
            "severity": "MEDIUM",
            "location": source,
            "confidence": "confirmed",
            "evidence": "JWT payload has no 'exp' claim; compromised tokens remain valid indefinitely.",
        })
    else:
        try:
            exp_f = float(exp)
            if exp_f < ref_now:
                findings.append({
                    "name": "Expired JWT Observed in Active Traffic",
                    "severity": "LOW",
                    "location": source,
                    "confidence": "confirmed",
                    "evidence": f"JWT 'exp' ({int(exp_f)}) is in the past; verify server enforces expiration.",
                })
            elif iat is not None and (exp_f - float(iat)) > (30 * 86400):
                days = int((exp_f - float(iat)) // 86400)
                findings.append({
                    "name": "Overly Long JWT Lifetime (>30 Days)",
                    "severity": "LOW",
                    "location": source,
                    "confidence": "confirmed",
                    "evidence": f"JWT lifetime is ~{days} days; use short-lived access tokens with refresh rotation.",
                })
        except (TypeError, ValueError):
            pass

    leaked_keys = [k for k in payload.keys() if str(k).lower() in SENSITIVE_JWT_CLAIMS]
    if leaked_keys:
        findings.append({
            "name": "Sensitive Data Stored in Unencrypted JWT Payload",
            "severity": "HIGH",
            "location": source,
            "confidence": "confirmed",
            "evidence": f"JWT payload (base64-readable) contains sensitive claim(s): {', '.join(sorted(leaked_keys))}.",
        })

    return findings


def _body_signature(body: str) -> tuple:
    """Return (is_json, sorted_json_keys_tuple, normalized_snippet) for structural comparison."""
    text = (body or "").strip()
    norm_snip = normalize_dynamic_body(text)[:2048]
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return True, tuple(sorted(obj.keys())), norm_snip
        except Exception:
            pass
    return False, (), norm_snip


def _is_candidate_protected(url: str) -> bool:
    path = (urlparse(url).path or "/").lower()
    return any(h in path for h in PROTECTED_PATH_HINTS)


def _calibrate_soft404(session: PersistentSession, base_url: str) -> str:
    try:
        probe = urljoin(base_url, f"/ws_authz_calib_{uuid.uuid4().hex[:10]}")
        resp = session.request("GET", probe, follow_redirects=False, allow_reauth=False)
        if resp["status"] == 200:
            return normalize_dynamic_body(resp.get("body", ""))[:2048]
    except Exception:
        pass
    return ""


def _responses_match_protected(p_body: str, s_body: str) -> tuple:
    """Return (is_match, similarity) comparing primary vs secondary responses."""
    p_is_json, p_keys, p_snip = _body_signature(p_body)
    s_is_json, s_keys, s_snip = _body_signature(s_body)
    similarity = SequenceMatcher(None, p_snip, s_snip).ratio() if (p_snip and s_snip) else 0.0
    same_json_schema = p_is_json and s_is_json and bool(p_keys) and p_keys == s_keys
    return (similarity >= 0.88 or (same_json_schema and similarity >= 0.65)), similarity


def _headers_with_forged_jwt(source: str, forged_jwt: str, base_headers: dict) -> dict:
    """Place a forged JWT into the matching Authorization header or Cookie slot."""
    hdrs = dict(base_headers or {})
    src = str(source or "Header:Authorization")
    if src.startswith(("Cookie:", "CookieJar:")):
        ck_name = src.split(":", 1)[1].strip() or "token"
        hdrs["Cookie"] = f"{ck_name}={forged_jwt}"
        hdrs.pop("Authorization", None)
    elif src.startswith("Header:"):
        hdr_name = src.split(":", 1)[1].strip() or "Authorization"
        val = f"Bearer {forged_jwt}" if hdr_name.lower() == "authorization" else forged_jwt
        hdrs[hdr_name] = val
    else:
        hdrs["Authorization"] = f"Bearer {forged_jwt}"
    return hdrs


def verify_jwt_active(
    primary_session: PersistentSession,
    tokens: list,
    auth_enforcing_urls: list,
    proxy: str = None,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
) -> tuple:
    """Actively test whether auth-enforcing endpoints accept `alg:none` or tampered-signature JWTs."""
    findings = []
    tested = 0
    if not tokens or not auth_enforcing_urls:
        return findings, tested

    target_urls = list(dict.fromkeys(auth_enforcing_urls))[:2]
    for item in tokens[:2]:
        tok = item.get("token", "") if isinstance(item, dict) else str(item)
        src = item.get("source", "Header:Authorization") if isinstance(item, dict) else "Header:Authorization"
        parts = tok.split(".")
        if len(parts) != 3:
            continue

        none_tok = f"{_b64url_encode_json({'alg': 'none', 'typ': 'JWT'})}.{parts[1]}."
        sig = parts[2] or "sig"
        flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
        tampered_tok = f"{parts[0]}.{parts[1]}.{flipped}"

        attacks = [
            ("JWT Signature Bypass via 'alg:none' Forgery", none_tok),
            ("JWT Signature Verification Disabled (Tampered Signature Accepted)", tampered_tok),
        ]

        for url in target_urls:
            if cancel_event is not None and cancel_event.is_set():
                break
            try:
                p_resp = primary_session.request("GET", url, follow_redirects=False, allow_reauth=False)
                if p_resp["status"] != 200:
                    continue
            except Exception:
                continue

            for attack_name, forged_tok in attacks:
                if cancel_event is not None and cancel_event.is_set():
                    break
                tested += 1
                probe_hdrs = _headers_with_forged_jwt(src, forged_tok, primary_session.default_headers)
                with PersistentSession(
                    timeout=timeout,
                    proxy_url=proxy,
                    default_headers=probe_hdrs,
                    use_cookie_jar=False,
                    cancel_event=cancel_event,
                ) as probe_sess:
                    try:
                        f_resp = probe_sess.request("GET", url, follow_redirects=False, allow_reauth=False)
                    except ScanCancelled:
                        raise
                    except Exception:
                        continue
                if f_resp["status"] == 200:
                    matched, sim = _responses_match_protected(p_resp.get("body", ""), f_resp.get("body", ""))
                    if matched:
                        findings.append({
                            "name": attack_name,
                            "severity": "CRITICAL",
                            "url": url,
                            "confidence": "confirmed",
                            "evidence": (
                                f"Auth-enforcing endpoint accepted forged JWT via {src} "
                                f"with HTTP 200 ({sim:.0%} match to authenticated response)."
                            ),
                            "poc_curl": build_curl_reproducer("GET", url, headers=probe_hdrs),
                        })
                        break  # Avoid duplicate hits on the same URL/token
    return findings, tested


def _extract_ids_from_json(obj) -> list:
    ids = []
    if isinstance(obj, dict):
        for k in _ID_JSON_KEYS:
            val = obj.get(k)
            if isinstance(val, (int, str)) and str(val).strip():
                s = str(val).strip()
                if s not in ids and len(s) <= 48:
                    ids.append(s)
        for v in obj.values():
            if isinstance(v, (dict, list)) and len(ids) < 6:
                for sub_id in _extract_ids_from_json(v):
                    if sub_id not in ids:
                        ids.append(sub_id)
    elif isinstance(obj, list):
        for elem in obj[:5]:
            for sub_id in _extract_ids_from_json(elem):
                if sub_id not in ids:
                    ids.append(sub_id)
    return ids[:5]


def _harvest_object_urls(
    primary_session: PersistentSession,
    resource_templates: list = None,
    candidate_urls: list = None,
    api_endpoints: list = None,
    cancel_event=None,
) -> list:
    """Collect concrete object-level resource URLs (from URL IDs & parent API collections)."""
    object_urls = []
    seen = set()

    def _add(u: str):
        if u and u not in seen:
            seen.add(u)
            object_urls.append(u)

    raw_pool = list(candidate_urls or [])
    for ep in api_endpoints or []:
        parts = str(ep).split(" ", 1)
        if len(parts) == 2 and parts[0].upper() == "GET":
            raw_pool.append(parts[1])

    for u in raw_pool:
        parsed = urlparse(u)
        if _ID_SEGMENT_RE.search(parsed.path or "") or _ID_QUERY_RE.search(parsed.query or ""):
            _add(u)

    # Harvest real IDs owned by primary session from parent OpenAPI collection endpoints
    for tpl_info in (resource_templates or [])[:10]:
        if cancel_event is not None and cancel_event.is_set():
            break
        template = tpl_info.get("template", "")
        path_params = tpl_info.get("path_params") or []
        if not template or len(path_params) != 1:
            continue
        p_name = path_params[0]
        placeholder = "{" + p_name + "}"
        if not template.endswith(placeholder):
            continue
        collection_url = template[: -len(placeholder)].rstrip("/")
        if not collection_url:
            continue
        try:
            resp = primary_session.request("GET", collection_url, follow_redirects=False, allow_reauth=False)
            if resp["status"] == 200 and resp.get("body", "").lstrip().startswith(("{", "[")):
                data = json.loads(resp["body"])
                for item_id in _extract_ids_from_json(data)[:3]:
                    _add(f"{collection_url}/{item_id}")
        except ScanCancelled:
            raise
        except Exception:
            continue

    return object_urls


def audit_bola_idor(
    primary_session: PersistentSession,
    secondary_session: PersistentSession,
    unauth_session: PersistentSession,
    base_url: str,
    object_urls: list,
    max_checks: int = 15,
    cancel_event=None,
) -> tuple:
    """Test whether a secondary authenticated user can access primary user's object URLs (BOLA/IDOR)."""
    findings = []
    tested = []
    baseline_sec = _calibrate_soft404(secondary_session, base_url)

    for url in list(dict.fromkeys(object_urls or []))[:max_checks]:
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            p_resp = primary_session.request("GET", url, follow_redirects=False, allow_reauth=False)
            if p_resp["status"] != 200 or len(p_resp.get("bytes", b"")) < 16:
                continue

            # Ensure endpoint enforces authentication unauthenticated (avoid public catalog FPs)
            u_resp = unauth_session.request("GET", url, follow_redirects=False, allow_reauth=False)
            if u_resp["status"] == 200:
                matched_pub, _ = _responses_match_protected(p_resp.get("body", ""), u_resp.get("body", ""))
                if matched_pub:
                    continue

            s_resp = secondary_session.request("GET", url, follow_redirects=False, allow_reauth=False)
            tested.append({"url": url, "primary_status": p_resp["status"], "secondary_status": s_resp["status"]})
            if s_resp["status"] != 200:
                continue

            s_body = s_resp.get("body", "")
            s_norm = normalize_dynamic_body(s_body)[:2048]
            if baseline_sec and SequenceMatcher(None, baseline_sec, s_norm).ratio() >= 0.85:
                continue

            p_body = p_resp.get("body", "")
            p_is_json, p_keys, p_snip = _body_signature(p_body)
            s_is_json, s_keys, s_snip = _body_signature(s_body)
            sim = SequenceMatcher(None, p_snip, s_snip).ratio() if (p_snip and s_snip) else 0.0
            same_schema = p_is_json and s_is_json and bool(p_keys) and p_keys == s_keys

            if sim >= 0.80 or (same_schema and sim >= 0.55):
                findings.append({
                    "name": "Broken Object Level Authorization (BOLA / IDOR)",
                    "severity": "HIGH",
                    "url": url,
                    "confidence": "confirmed",
                    "evidence": (
                        f"Secondary user retrieved primary user's protected object with HTTP 200 "
                        f"(unauthenticated HTTP {u_resp['status']}, similarity {sim:.0%})."
                    ),
                    "poc_curl": build_curl_reproducer("GET", url, headers=secondary_session.default_headers),
                })
        except ScanCancelled:
            raise
        except Exception:
            continue

    return findings, tested


def _benign_json_body(sample_body) -> str:
    """Build a minimal, structurally-valid JSON body from OpenAPI schema example siblings (benign values only)."""
    if isinstance(sample_body, dict) and sample_body:
        safe = {}
        for k, v in list(sample_body.items())[:25]:
            if isinstance(v, (str, int, float, bool)) or v is None or isinstance(v, (dict, list)):
                safe[k] = v
            else:
                safe[k] = str(v)
        try:
            return json.dumps(safe)
        except Exception:
            return "{}"
    return "{}"


# =====================================================================================
# GraphQL Access-Control Differential (read-only queries ONLY; mutations are never executed)
# =====================================================================================

def _gql_execute(session: PersistentSession, url: str, query: str) -> tuple:
    """Execute a single read-only GraphQL query; return (status, text, data_obj, errors)."""
    hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
    body = json.dumps({"query": query})
    resp = session.request("POST", url, headers=hdrs, body=body, follow_redirects=False, allow_reauth=False)
    status = resp["status"]
    text = resp.get("body", "") or ""
    data_obj, errors = None, None
    if text.lstrip().startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                data_obj = parsed.get("data")
                errors = parsed.get("errors")
        except Exception:
            pass
    return status, text, data_obj, errors


def _gql_auth_rejected(status: int, text: str, errors) -> bool:
    if status in (401, 403):
        return True
    if errors:
        low = (text or "").lower()
        return any(h in low for h in _GQL_AUTH_ERROR_HINTS)
    return False


def _gql_probe_field(session: PersistentSession, url: str, field: str) -> dict:
    """Probe one root QUERY field read-only. Returns {accessible, snippet, auth_rejected, needs_args}."""
    out = {"accessible": False, "snippet": "", "auth_rejected": False, "needs_args": False}
    for query in ("{ %s }" % field, "{ %s { __typename } }" % field):
        try:
            status, text, data_obj, errors = _gql_execute(session, url, query)
        except ScanCancelled:
            raise
        except Exception:
            return out
        if _gql_auth_rejected(status, text, errors):
            out["auth_rejected"] = True
            return out
        low = (text or "").lower()
        has_subfield_err = bool(errors) and any(h in low for h in _GQL_SUBFIELD_HINTS)
        if errors and not has_subfield_err and any(h in low for h in _GQL_ARG_HINTS):
            out["needs_args"] = True
            return out
        val = data_obj.get(field) if isinstance(data_obj, dict) else None
        if status == 200 and val is not None:
            out["accessible"] = True
            out["snippet"] = json.dumps(val, sort_keys=True, default=str)[:4096]
            return out
        if not has_subfield_err:
            break
    return out


def _select_gql_fields(fields: list, cap: int = 6) -> list:
    """Prioritize sensitive-looking root query fields, then fill with the rest (skip introspection fields)."""
    picked = []
    for f in fields or []:
        if f and f not in picked and str(f).lower() in _GQL_SENSITIVE_FIELDS:
            picked.append(f)
    for f in fields or []:
        if len(picked) >= cap:
            break
        if f and f not in picked and not str(f).startswith("__"):
            picked.append(f)
    return picked[:cap]


def audit_graphql_authz(
    primary_session: PersistentSession,
    secondary_session: PersistentSession,
    graphql_endpoints: list,
    unauth_session: PersistentSession = None,
    secondary_label: str = "unauthenticated",
    max_checks: int = 12,
    cancel_event=None,
) -> tuple:
    """Replay read-only GraphQL root queries across primary vs secondary/unauth sessions.

    Never executes mutations (state-changing). Flags:
      - unauthenticated readability of sensitive root query fields (Broken Access Control)
      - cross-account readability of auth-enforcing fields (GraphQL BOLA)
    Returns (findings, tested).
    """
    findings = []
    tested = []
    checks = 0
    for info in list(graphql_endpoints or [])[:5]:
        if checks >= max_checks:
            break
        url = (info or {}).get("url", "")
        if not url:
            continue
        for field in _select_gql_fields(info.get("queries") or []):
            if checks >= max_checks:
                break
            if cancel_event is not None and cancel_event.is_set():
                break
            p = _gql_probe_field(primary_session, url, field)
            if not p["accessible"]:
                continue
            checks += 1
            sensitive = str(field).lower() in _GQL_SENSITIVE_FIELDS
            poc_body = json.dumps({"query": "{ %s }" % field})

            if secondary_label == "unauthenticated":
                u = _gql_probe_field(secondary_session, url, field)
                tested.append({"url": url, "field": field, "secondary": "data" if u["accessible"] else "blocked"})
                if u["accessible"] and sensitive:
                    sim = SequenceMatcher(None, p["snippet"], u["snippet"]).ratio() if (p["snippet"] and u["snippet"]) else 0.0
                    if sim >= 0.80 or (p["snippet"] and p["snippet"] == u["snippet"]):
                        findings.append({
                            "name": "GraphQL Broken Access Control (Sensitive Query Readable Unauthenticated)",
                            "severity": "HIGH",
                            "url": url,
                            "confidence": "firm",
                            "evidence": (
                                f"Root query field '{field}' returned data to an unauthenticated session "
                                f"({sim:.0%} match to the authenticated response)."
                            ),
                            "evidence_snippet": p["snippet"][:240],
                            "poc_curl": build_curl_reproducer(
                                "POST", url, headers={"Content-Type": "application/json"}, body=poc_body
                            ),
                        })
            else:
                enforces_auth = True
                if unauth_session is not None:
                    u = _gql_probe_field(unauth_session, url, field)
                    if u["accessible"]:
                        enforces_auth = False  # publicly readable -> not an authorization gap
                if not enforces_auth:
                    continue
                s = _gql_probe_field(secondary_session, url, field)
                tested.append({"url": url, "field": field, "secondary": "data" if s["accessible"] else "blocked"})
                if s["accessible"]:
                    sim = SequenceMatcher(None, p["snippet"], s["snippet"]).ratio() if (p["snippet"] and s["snippet"]) else 0.0
                    if sim >= 0.80 or (p["snippet"] and p["snippet"] == s["snippet"]):
                        findings.append({
                            "name": "GraphQL Broken Object Level Authorization (BOLA)",
                            "severity": "HIGH",
                            "url": url,
                            "confidence": "confirmed",
                            "evidence": (
                                f"Secondary user read the primary user's auth-enforcing GraphQL field '{field}' "
                                f"({sim:.0%} data match)."
                            ),
                            "evidence_snippet": p["snippet"][:240],
                            "poc_curl": build_curl_reproducer(
                                "POST", url,
                                headers={**(secondary_session.default_headers or {}), "Content-Type": "application/json"},
                                body=poc_body,
                            ),
                        })
    return findings, tested


# =====================================================================================
# Active CSRF Verification: SameSite hygiene (passive) + optional token-enforcement probe
# =====================================================================================

def _parse_cookie_attrs(set_cookie_line: str) -> tuple:
    """Return (name, attr_names_set, samesite_value_lower) parsed from a Set-Cookie header line."""
    parts = [p.strip() for p in str(set_cookie_line or "").split(";")]
    if not parts or "=" not in parts[0]:
        return "", set(), ""
    name = parts[0].split("=", 1)[0].strip()
    attrs = set()
    samesite = ""
    for attr in parts[1:]:
        low = attr.lower()
        key = low.split("=", 1)[0].strip()
        attrs.add(key)
        if key == "samesite":
            samesite = attr.split("=", 1)[1].strip().lower() if "=" in attr else ""
    return name, attrs, samesite


def audit_csrf(
    primary_session: PersistentSession,
    base_url: str,
    write_operations: list = None,
    test_active: bool = False,
    max_checks: int = 10,
    cancel_event=None,
) -> tuple:
    """CSRF posture audit.

    Part A (always, non-destructive GET): session-cookie SameSite hygiene.
    Part B (opt-in via test_active; cookie-auth only): replay state-changing requests with a
      cross-site Origin and no anti-CSRF token to detect missing origin/token enforcement.
    Returns (findings, tested).
    """
    findings = []
    tested = []
    session_cookie_present = False

    try:
        resp = primary_session.request("GET", base_url, follow_redirects=True, allow_reauth=False)
        for line in resp.get("set_cookies", []) or []:
            name, _attrs, samesite = _parse_cookie_attrs(line)
            if not name:
                continue
            low_name = name.lower()
            is_session = any(h in low_name for h in _CSRF_SESSION_COOKIE_HINTS)
            is_csrf = any(h in low_name for h in _CSRF_TOKEN_COOKIE_HINTS)
            if is_session and not is_csrf:
                session_cookie_present = True
                if samesite in ("", "none"):
                    sev = "MEDIUM" if samesite == "" else "LOW"
                    detail = "omits the SameSite attribute" if samesite == "" else "sets SameSite=None"
                    findings.append({
                        "name": "Session Cookie Weak SameSite Policy (CSRF Exposure)",
                        "severity": sev,
                        "location": f"Set-Cookie: {name}",
                        "confidence": "firm",
                        "evidence": (
                            f"Authentication cookie '{name}' {detail}; with cookie-based auth this widens "
                            "cross-site request forgery (CSRF) exposure. Prefer SameSite=Lax/Strict."
                        ),
                    })
    except ScanCancelled:
        raise
    except Exception:
        pass

    if not session_cookie_present:
        try:
            jar = primary_session.get_cookies(urlparse(base_url).hostname or "")
            session_cookie_present = any(
                any(h in str(k).lower() for h in _CSRF_SESSION_COOKIE_HINTS)
                and not any(h in str(k).lower() for h in _CSRF_TOKEN_COOKIE_HINTS)
                for k in (jar or {})
            )
        except Exception:
            pass

    if test_active and session_cookie_present and write_operations:
        for op in list(write_operations)[:max_checks]:
            if cancel_event is not None and cancel_event.is_set():
                break
            method = str(op.get("method", "POST")).upper()
            url = op.get("url", "")
            raw_path = str(op.get("raw_path") or url).lower()
            if method not in ("POST", "PUT", "PATCH", "DELETE") or not url:
                continue
            if any(h in raw_path for h in _CSRF_SAFE_PATH_HINTS):
                continue
            body = _benign_json_body(op.get("sample_body"))
            hdrs = {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "Origin": _CSRF_CROSS_ORIGIN,
                "Referer": _CSRF_CROSS_ORIGIN + "/",
            }
            try:
                resp = primary_session.request(method, url, headers=hdrs, body=body, follow_redirects=False, allow_reauth=False)
            except ScanCancelled:
                raise
            except Exception:
                continue
            tested.append({"url": url, "method": method, "status": resp["status"]})
            if resp["status"] in (200, 201, 204):
                findings.append({
                    "name": f"Missing Anti-CSRF Enforcement ({method} State-Changing Request)",
                    "severity": "MEDIUM",
                    "url": url,
                    "confidence": "firm",
                    "evidence": (
                        f"Cookie-authenticated {method} succeeded (HTTP {resp['status']}) with a cross-site Origin "
                        "and no anti-CSRF token; the endpoint does not verify request origin."
                    ),
                    "poc_curl": build_curl_reproducer(method, url, headers=hdrs, body=body),
                })
    return findings, tested


def audit_access_control_diff(
    primary_session: PersistentSession,
    secondary_session: PersistentSession,
    base_url: str,
    candidate_urls: list,
    secondary_label: str = "unauthenticated",
    api_endpoints: list = None,
    write_operations: list = None,
    test_write_methods: bool = False,
    unauth_session: PersistentSession = None,
    max_checks: int = 25,
    cancel_event=None,
) -> tuple:
    """Replay protected/API endpoints under primary vs secondary sessions to detect missing authz checks."""
    findings = []
    tested = []
    auth_enforcing_urls = []

    baseline_body = _calibrate_soft404(secondary_session, base_url)

    pool = [u for u in dict.fromkeys(candidate_urls or []) if _is_candidate_protected(u)]
    for ep in api_endpoints or []:
        parts = str(ep).split(" ", 1)
        if len(parts) == 2 and parts[0].upper() == "GET":
            ep_url = parts[1].strip()
            if ep_url not in pool:
                pool.append(ep_url)

    targets = pool[:max_checks]

    for url in targets:
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            p_resp = primary_session.request("GET", url, follow_redirects=False, allow_reauth=False)
            if p_resp["status"] != 200 or len(p_resp.get("bytes", b"")) < 16:
                continue

            s_resp = secondary_session.request("GET", url, follow_redirects=False, allow_reauth=False)
            tested.append({"url": url, "method": "GET", "primary_status": p_resp["status"], "secondary_status": s_resp["status"]})

            if s_resp["status"] in (401, 403):
                auth_enforcing_urls.append(url)
                continue
            if s_resp["status"] != 200:
                continue

            p_body = p_resp.get("body", "")
            s_body = s_resp.get("body", "")

            if baseline_body and SequenceMatcher(None, baseline_body, normalize_dynamic_body(s_body)[:2048]).ratio() >= 0.85:
                continue

            # When comparing two authenticated roles, skip intentionally public endpoints
            if unauth_session is not None and secondary_label != "unauthenticated":
                try:
                    u_resp = unauth_session.request("GET", url, follow_redirects=False, allow_reauth=False)
                    if u_resp["status"] == 200:
                        matched_pub, _ = _responses_match_protected(p_body, u_resp.get("body", ""))
                        if matched_pub:
                            continue
                    elif u_resp["status"] in (401, 403):
                        auth_enforcing_urls.append(url)
                except ScanCancelled:
                    raise
                except Exception:
                    pass

            matched, similarity = _responses_match_protected(p_body, s_body)
            if matched:
                sev = "HIGH" if secondary_label == "unauthenticated" else "MEDIUM"
                findings.append({
                    "name": f"Potential Broken Access Control ({secondary_label} access)",
                    "severity": sev,
                    "url": url,
                    "confidence": "likely",
                    "evidence": (
                        f"Protected-looking endpoint returned HTTP 200 for both primary ({len(p_body)}B) "
                        f"and {secondary_label} ({len(s_body)}B, similarity {similarity:.0%})."
                    ),
                    "poc_curl": build_curl_reproducer("GET", url, headers=secondary_session.default_headers),
                })
        except ScanCancelled:
            raise
        except Exception:
            continue

    # Optional BFLA write-method authorization check (explicit opt-in via --authz-write-probes).
    # v5.7.0: schema-synthesized benign body + differential confirmation against the unauth session.
    if test_write_methods and write_operations:
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        for op in write_operations[:15]:
            if cancel_event is not None and cancel_event.is_set():
                break
            method = str(op.get("method", "POST")).upper()
            url = op.get("url", "")
            raw_path = str(op.get("raw_path") or url).lower()
            if not url or any(pub in raw_path for pub in ("login", "register", "signup", "logout", "token")):
                continue
            body = _benign_json_body(op.get("sample_body"))
            try:
                s_resp = secondary_session.request(
                    method, url, headers=hdrs, body=body, follow_redirects=False, allow_reauth=False
                )
            except ScanCancelled:
                raise
            except Exception:
                continue
            tested.append({"url": url, "method": method, "primary_status": "-", "secondary_status": s_resp["status"]})
            status = s_resp["status"]
            if status not in (200, 201, 204, 400, 422):
                continue

            if status in (200, 201, 204):
                # Strong signal: the write was accepted. Confirm differentially against the unauth session.
                unauth_accepts = None
                if unauth_session is not None:
                    try:
                        u_resp = unauth_session.request(
                            method, url, headers=hdrs, body=body, follow_redirects=False, allow_reauth=False
                        )
                        unauth_accepts = u_resp["status"] in (200, 201, 204)
                    except ScanCancelled:
                        raise
                    except Exception:
                        unauth_accepts = None
                if unauth_accepts:
                    findings.append({
                        "name": f"Missing Function-Level Authorization ({method} Write Open to Any Session)",
                        "severity": "HIGH",
                        "url": url,
                        "confidence": "firm",
                        "evidence": (
                            f"Write endpoint {method} {url} accepted both the {secondary_label} and the "
                            f"unauthenticated probe (HTTP {status}); no function-level authorization is enforced."
                        ),
                        "poc_curl": build_curl_reproducer(method, url, headers=hdrs, body=body),
                    })
                else:
                    conf = "confirmed" if unauth_accepts is False else "firm"
                    tail = (
                        " while the unauthenticated probe was rejected."
                        if unauth_accepts is False else " (schema-synthesized benign body)."
                    )
                    findings.append({
                        "name": f"Broken Function Level Authorization (BFLA - {method} {secondary_label})",
                        "severity": "HIGH",
                        "url": url,
                        "confidence": conf,
                        "evidence": (
                            f"Write endpoint {method} {url} accepted the {secondary_label} write (HTTP {status}) "
                            f"instead of rejecting with 401/403{tail}"
                        ),
                        "poc_curl": build_curl_reproducer(
                            method, url, headers={**(secondary_session.default_headers or {}), **hdrs}, body=body
                        ),
                    })
            else:
                # 400/422: the request reached body validation PAST the authorization layer. A function-level
                # authz check rejects with 401/403 regardless of body validity, so reaching validation = BFLA.
                findings.append({
                    "name": f"Broken Function Level Authorization (BFLA - {method} {secondary_label})",
                    "severity": "MEDIUM",
                    "url": url,
                    "confidence": "likely",
                    "evidence": (
                        f"Write endpoint {method} {url} reached request validation (HTTP {status}) for the "
                        f"{secondary_label} probe instead of rejecting with 401/403, indicating function-level "
                        "authorization is not enforced."
                    ),
                    "poc_curl": build_curl_reproducer(
                        method, url, headers={**(secondary_session.default_headers or {}), **hdrs}, body=body
                    ),
                })

    return findings, tested, auth_enforcing_urls


def run_auth_audit(
    target_url: str,
    primary_session: PersistentSession = None,
    secondary_profile: dict = None,
    candidate_urls: list = None,
    observed_tokens: list = None,
    api_endpoints: list = None,
    resource_templates: list = None,
    write_operations: list = None,
    test_write_methods: bool = False,
    graphql_endpoints: list = None,
    csrf_active: bool = False,
    proxy: str = None,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
) -> dict:
    """Main runner for Module 12: JWT Hygiene, Active JWT Proof, BOLA/IDOR & Access Control."""
    target_url = normalize_url(target_url)
    print_info(f"Auditing Authentication, JWT Hygiene & Access Control on: {Colors.BOLD}{target_url}{Colors.RESET}")

    findings = []
    jwt_checked = 0
    jwt_active_tested = 0
    diff_tested = []
    bola_tested = []
    gql_tested_count = 0
    csrf_tested = []
    auth_enforcing_urls = []

    with managed_session(primary_session, timeout=timeout, proxy_url=proxy, cancel_event=cancel_event) as p_sess:
        tokens = list(observed_tokens or [])
        tokens.extend(extract_bearer_or_jwt_tokens(p_sess.default_headers, p_sess.get_cookies()))
        dedup_tokens = []
        seen_toks = set()
        for item in tokens:
            tok = item.get("token", "") if isinstance(item, dict) else str(item)
            src = item.get("source", "Session") if isinstance(item, dict) else "Discovered"
            if not tok or tok in seen_toks:
                continue
            seen_toks.add(tok)
            dedup_tokens.append({"token": tok, "source": src})
            jwt_checked += 1
            findings.extend(audit_jwt_token(tok, source=src))

        has_primary_auth = bool(p_sess.default_headers or p_sess.get_cookies())
        has_candidates = bool(candidate_urls or api_endpoints or write_operations or resource_templates or graphql_endpoints)

        if (has_primary_auth or secondary_profile) and has_candidates:
            sec_label = "secondary-role" if secondary_profile else "unauthenticated"
            with PersistentSession(
                timeout=timeout, proxy_url=proxy, use_cookie_jar=True, cancel_event=cancel_event
            ) as s_sess:
                unauth_ctx = PersistentSession(
                    timeout=timeout, proxy_url=proxy, use_cookie_jar=False, cancel_event=cancel_event
                ) if secondary_profile else None
                try:
                    if secondary_profile:
                        authenticate_session(s_sess, secondary_profile, target_url)

                    diff_findings, diff_tested, auth_enforcing_urls = audit_access_control_diff(
                        p_sess,
                        s_sess,
                        target_url,
                        candidate_urls,
                        secondary_label=sec_label,
                        api_endpoints=api_endpoints,
                        write_operations=write_operations,
                        test_write_methods=test_write_methods,
                        unauth_session=unauth_ctx,
                        cancel_event=cancel_event,
                    )
                    findings.extend(diff_findings)

                    if graphql_endpoints:
                        gql_findings, gql_tested = audit_graphql_authz(
                            p_sess,
                            s_sess,
                            graphql_endpoints,
                            unauth_session=unauth_ctx,
                            secondary_label=sec_label,
                            cancel_event=cancel_event,
                        )
                        findings.extend(gql_findings)
                        gql_tested_count = len(gql_tested)

                    if secondary_profile and has_primary_auth:
                        obj_urls = _harvest_object_urls(
                            p_sess,
                            resource_templates=resource_templates,
                            candidate_urls=candidate_urls,
                            api_endpoints=api_endpoints,
                            cancel_event=cancel_event,
                        )
                        if obj_urls:
                            bola_findings, bola_tested = audit_bola_idor(
                                p_sess, s_sess, unauth_ctx, target_url, obj_urls, cancel_event=cancel_event
                            )
                            findings.extend(bola_findings)
                finally:
                    if unauth_ctx is not None:
                        unauth_ctx.close()
        elif not has_primary_auth:
            print_info("No primary auth headers/profile active — skipping differential access-control replay.")

        # CSRF hygiene (SameSite) + optional active anti-CSRF enforcement probe (v5.7.0)
        csrf_findings, csrf_tested = audit_csrf(
            p_sess,
            target_url,
            write_operations=write_operations,
            test_active=csrf_active,
            cancel_event=cancel_event,
        )
        findings.extend(csrf_findings)

        # Active JWT forgery proof against endpoints proven to enforce authentication
        if dedup_tokens and not auth_enforcing_urls and has_candidates and secondary_profile:
            # Probe unauthenticated once so active JWT tests still have confirmed auth-enforcing URLs
            with PersistentSession(
                timeout=timeout, proxy_url=proxy, use_cookie_jar=False, cancel_event=cancel_event
            ) as unauth_sess:
                _, _, auth_enforcing_urls = audit_access_control_diff(
                    p_sess, unauth_sess, target_url, candidate_urls,
                    secondary_label="unauthenticated", api_endpoints=api_endpoints,
                    max_checks=10, cancel_event=cancel_event,
                )

        if dedup_tokens and auth_enforcing_urls:
            jwt_act_findings, jwt_active_tested = verify_jwt_active(
                p_sess,
                dedup_tokens,
                auth_enforcing_urls,
                proxy=proxy,
                timeout=timeout,
                cancel_event=cancel_event,
            )
            findings.extend(jwt_act_findings)

    if findings:
        rows = [[f["severity"], f["name"], f.get("url") or f.get("location", "-"), f["evidence"][:48]] for f in findings]
        print_table(["Severity", "Auth / Access Control Finding", "Location", "Evidence"], rows)
        for f in findings:
            fn = print_danger if f["severity"] in ("CRITICAL", "HIGH") else print_warning
            fn(f"[{f['severity']}] {f['name']} @ {f.get('url') or f.get('location', '-')}")
    else:
        print_success(
            f"Auth audit complete ({jwt_checked} JWT checked, {jwt_active_tested} active JWT probes, "
            f"{len(diff_tested)} endpoints replayed, {len(bola_tested)} BOLA probes, "
            f"{gql_tested_count} GraphQL AuthZ probes, {len(csrf_tested)} CSRF probes): no issues flagged."
        )

    return {
        "jwt_tokens_checked": jwt_checked,
        "jwt_active_tested": jwt_active_tested,
        "differential_endpoints_tested": len(diff_tested),
        "differential_results": diff_tested,
        "bola_tested": len(bola_tested),
        "graphql_authz_tested": gql_tested_count,
        "csrf_tested": len(csrf_tested),
        "findings": findings,
    }
