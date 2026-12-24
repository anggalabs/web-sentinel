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


_IDENTITY_JSON_KEYS = {
    "id", "uuid", "uid", "user_id", "userid", "account_id", "accountid",
    "email", "username", "user", "login", "owner", "sub", "subject",
    "name", "customer_id", "tenant_id",
}


def _collect_identity_map(obj, prefix: str = "", depth: int = 0) -> dict:
    """Collect identity-bearing scalar fields from a JSON dict (up to depth 2)."""
    out = {}
    if depth > 2 or not isinstance(obj, dict):
        return out
    for k, v in obj.items():
        kl = str(k).lower()
        path = f"{prefix}.{kl}" if prefix else kl
        if kl in _IDENTITY_JSON_KEYS and isinstance(v, (str, int, float)) and str(v).strip():
            out[path] = str(v).strip()
        elif isinstance(v, dict):
            out.update(_collect_identity_map(v, prefix=path, depth=depth + 1))
    return out


def _json_identities_conflict(p_obj, s_obj) -> bool:
    """Return True if two JSON objects carry distinct user/object identity values (isolated per-user data)."""
    if not isinstance(p_obj, dict) or not isinstance(s_obj, dict):
        return False
    p_ids = _collect_identity_map(p_obj)
    s_ids = _collect_identity_map(s_obj)
    for k, pv in p_ids.items():
        if k in s_ids and s_ids[k] != pv:
            return True
    return False


def _responses_match_protected(p_body: str, s_body: str, check_identity: bool = False) -> tuple:
    """Return (is_match, similarity) comparing primary vs secondary responses."""
    p_is_json, p_keys, p_snip = _body_signature(p_body)
    s_is_json, s_keys, s_snip = _body_signature(s_body)
    similarity = SequenceMatcher(None, p_snip, s_snip).ratio() if (p_snip and s_snip) else 0.0
    if check_identity and p_is_json and s_is_json:
        try:
            p_obj = json.loads((p_body or "").strip())
            s_obj = json.loads((s_body or "").strip())
            if _json_identities_conflict(p_obj, s_obj):
                return False, similarity
        except Exception:
            pass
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


def _extract_ids_from_json(obj, preferred_keys=None) -> list:
    ids = []
    pref = []
    for pk in (preferred_keys or ()):
        s = str(pk or "").strip()
        if s and s not in pref:
            pref.append(s)
    key_order = tuple(pref) + tuple(k for k in _ID_JSON_KEYS if k not in pref)

    if isinstance(obj, dict):
        # Match exact or case-insensitive preferred/standard identifier keys
        lower_map = {str(k).lower(): v for k, v in obj.items()}
        for k in key_order:
            val = obj.get(k) if k in obj else lower_map.get(str(k).lower())
            if isinstance(val, (int, str)) and str(val).strip():
                s = str(val).strip()
                if s not in ids and len(s) <= 64:
                    ids.append(s)
        for v in obj.values():
            if isinstance(v, (dict, list)) and len(ids) < 6:
                for sub_id in _extract_ids_from_json(v, preferred_keys=preferred_keys):
                    if sub_id not in ids:
                        ids.append(sub_id)
    elif isinstance(obj, list):
        for elem in obj[:5]:
            for sub_id in _extract_ids_from_json(elem, preferred_keys=preferred_keys):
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
    from urllib.parse import quote as _url_quote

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
                for item_id in _extract_ids_from_json(data, preferred_keys=(p_name,))[:3]:
                    _add(f"{collection_url}/{_url_quote(str(item_id), safe='')}")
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

_GQL_ID_ARG_HINTS = ("id", "uid", "uuid", "code", "slug", "key", "number", "num", "email", "username")
_GQL_ERR_ARG_RE = re.compile(
    r'argument\s+["\']([A-Za-z_][A-Za-z0-9_]*)["\'](?:\s+of\s+type\s+["\']([A-Za-z0-9_\[\]!]+)["\'])?',
    re.I,
)
_GQL_ENUM_SAFE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_GQL_SEED_QUERY_HINTS = (
    "me", "viewer", "currentuser", "myprofile", "myaccount", "myorders",
    "profile", "account", "accounts", "users", "orders", "invoices", "vehicles",
)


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


def _is_typename_only_value(val) -> bool:
    """Return True if GraphQL field data only carries __typename (insufficient to prove cross-account BOLA)."""
    if isinstance(val, dict):
        return bool(val) and set(val.keys()) <= {"__typename"}
    if isinstance(val, list) and val:
        return all(isinstance(item, dict) and set(item.keys()) <= {"__typename"} for item in val)
    return False


def _gql_is_id_arg(name: str) -> bool:
    low = str(name or "").lower()
    return low == "id" or low.endswith("id") or low.endswith("_id") or any(h == low for h in _GQL_ID_ARG_HINTS)


def _gql_pick_seed_value(arg_name: str, gql_type: str, seed_ids: list):
    """Pick a primary-owned concrete ID compatible with the GraphQL argument type."""
    if not seed_ids:
        return None
    t_low = str(gql_type or "").lower()
    if t_low == "int":
        for sid in seed_ids:
            if str(sid).isdigit():
                return int(str(sid))
        return None
    if "email" in str(arg_name or "").lower():
        for sid in seed_ids:
            if "@" in str(sid):
                return str(sid)
    for sid in seed_ids:
        s = str(sid).strip()
        if s:
            return s
    return None


def _gql_format_arg_literal(arg: dict, seed_ids: list = None, depth: int = 0):
    """Synthesize a benign read-only GraphQL literal string for a query argument."""
    if not isinstance(arg, dict) or depth > 1:
        return None
    name = str(arg.get("name") or "")
    tname = str(arg.get("type") or "String")
    kind = str(arg.get("kind") or "SCALAR").upper()
    is_list = bool(arg.get("is_list"))
    t_low = tname.lower()

    if kind == "INPUT_OBJECT":
        in_fields = arg.get("input_fields") or []
        chosen = [f for f in in_fields if f.get("required")] or in_fields[:2]
        pairs = []
        for inf in chosen[:4]:
            lit = _gql_format_arg_literal(inf, seed_ids=seed_ids, depth=depth + 1)
            if lit is not None:
                pairs.append(f"{inf['name']}: {lit}")
        if not pairs:
            return None
        val_str = "{ " + ", ".join(pairs) + " }"
        return f"[{val_str}]" if is_list else val_str

    if kind == "ENUM":
        for ev in arg.get("enum_values") or []:
            if _GQL_ENUM_SAFE_RE.match(str(ev)):
                return f"[{ev}]" if is_list else str(ev)
        return None

    seed_val = _gql_pick_seed_value(name, tname, seed_ids or []) if _gql_is_id_arg(name) else None
    if t_low == "int":
        lit = str(seed_val if isinstance(seed_val, int) else 1)
    elif t_low == "float":
        lit = "1.0"
    elif t_low == "boolean":
        lit = "false"
    elif t_low == "id":
        lit = json.dumps(str(seed_val if seed_val is not None else "1"))
    else:
        default_str = "1" if _gql_is_id_arg(name) else "test"
        lit = json.dumps(str(seed_val if seed_val is not None else default_str))
    return f"[{lit}]" if is_list else lit


def _gql_build_args_clause(args: list, seed_ids: list = None, include_optional_id: bool = True) -> str:
    """Build a GraphQL `(arg: val, ...)` clause for required args and optional object-ID args."""
    if not args:
        return ""
    selected = [a for a in args if a.get("required")]
    if not selected and include_optional_id:
        opt_ids = [a for a in args if _gql_is_id_arg(a.get("name", ""))]
        if opt_ids:
            selected = [opt_ids[0]]
    if not selected:
        return ""
    parts = []
    for a in selected[:4]:
        lit = _gql_format_arg_literal(a, seed_ids=seed_ids)
        if lit is None:
            if a.get("required"):
                return ""
            continue
        parts.append(f"{a['name']}: {lit}")
    return f"({', '.join(parts)})" if parts else ""


def _gql_build_probe_queries(field_spec: dict, seed_ids: list = None) -> list:
    """Return ordered candidate `(query_str, args_clause)` tuples for a read-only root query field."""
    fname = str(field_spec.get("name") or "").strip()
    if not fname:
        return []
    args = field_spec.get("args") or []
    scalars = [str(s) for s in (field_spec.get("scalar_fields") or []) if s]
    nested_parts = []
    for nf in (field_spec.get("nested_fields") or [])[:2]:
        if isinstance(nf, dict) and nf.get("name") and nf.get("scalars"):
            sub_sels = [str(s) for s in nf["scalars"][:4] if s]
            if sub_sels:
                nested_parts.append(f"{nf['name']} {{ {' '.join(sub_sels)} }}")
    rkind = str(field_spec.get("return_kind") or "").upper()
    args_clause = _gql_build_args_clause(args, seed_ids=seed_ids, include_optional_id=True)
    call = f"{fname}{args_clause}"

    queries = []
    combined_sel = ""
    if nested_parts and (not scalars or len(scalars) < 4):
        combined_sel = " ".join(scalars[:4] + nested_parts)
        queries.append((f"{{ {call} {{ {combined_sel} }} }}", args_clause))
    if scalars:
        sel = " ".join(scalars[:6])
        queries.append((f"{{ {call} {{ {sel} }} }}", args_clause))
        queries.append((f"{{ {call} {{ __typename }} }}", args_clause))
    elif combined_sel:
        queries.append((f"{{ {call} {{ __typename }} }}", args_clause))
    elif rkind in ("SCALAR", "ENUM"):
        queries.append((f"{{ {call} }}", args_clause))
    else:
        queries.append((f"{{ {call} }}", args_clause))
        queries.append((f"{{ {call} {{ __typename }} }}", args_clause))

    # If we added an optional ID arg (no required args), also allow a zero-arg fallback
    if args_clause and not any(a.get("required") for a in args):
        if combined_sel:
            queries.append((f"{{ {fname} {{ {combined_sel} }} }}", ""))
        elif scalars:
            queries.append((f"{{ {fname} {{ {' '.join(scalars[:6])} }} }}", ""))
        else:
            queries.append((f"{{ {fname} }}", ""))
    return queries


def _gql_probe_exact(session: PersistentSession, url: str, field_name: str, query: str) -> dict:
    """Execute one exact read-only GraphQL query and normalize the result."""
    out = {"accessible": False, "snippet": "", "value": None, "query": query, "auth_rejected": False}
    try:
        status, text, data_obj, errors = _gql_execute(session, url, query)
    except ScanCancelled:
        raise
    except Exception:
        return out
    if _gql_auth_rejected(status, text, errors):
        out["auth_rejected"] = True
        return out
    val = data_obj.get(field_name) if isinstance(data_obj, dict) else None
    if status == 200 and val is not None:
        out["accessible"] = True
        out["value"] = val
        out["snippet"] = json.dumps(val, sort_keys=True, default=str)[:4096]
    return out


def _gql_probe_field(session: PersistentSession, url: str, field_spec, seed_ids: list = None) -> dict:
    """Probe one root QUERY field read-only (supports field name string or structured query_details dict)."""
    spec = field_spec if isinstance(field_spec, dict) else {"name": str(field_spec or "")}
    field = str(spec.get("name") or "").strip()
    out = {
        "accessible": False, "snippet": "", "value": None, "query": "",
        "args_used": "", "auth_rejected": False, "needs_args": False,
    }
    if not field:
        return out

    candidates = _gql_build_probe_queries(spec, seed_ids=seed_ids)
    retried_err_arg = False
    idx = 0
    while idx < len(candidates):
        query, args_clause = candidates[idx]
        idx += 1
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
            if not retried_err_arg and not args_clause:
                err_msgs = " ".join(
                    str(e.get("message", "")) for e in (errors or []) if isinstance(e, dict)
                ) if isinstance(errors, list) else ""
                m = _GQL_ERR_ARG_RE.search(err_msgs or text or "")
                if m:
                    retried_err_arg = True
                    arg_nm = m.group(1)
                    raw_t = (m.group(2) or "String").strip("[]!")
                    inferred = {
                        "name": arg_nm,
                        "type": raw_t,
                        "kind": "SCALAR",
                        "required": True,
                        "is_list": "[" in (m.group(2) or ""),
                    }
                    inferred_clause = _gql_build_args_clause([inferred], seed_ids=seed_ids)
                    if inferred_clause:
                        scalars = [str(s) for s in (spec.get("scalar_fields") or []) if s]
                        if scalars:
                            inferred_qs = [(f"{{ {field}{inferred_clause} {{ {' '.join(scalars[:6])} }} }}", inferred_clause)]
                        else:
                            inferred_qs = [
                                (f"{{ {field}{inferred_clause} }}", inferred_clause),
                                (f"{{ {field}{inferred_clause} {{ __typename }} }}", inferred_clause),
                            ]
                        candidates[idx:idx] = inferred_qs
                        continue
            return out
        val = data_obj.get(field) if isinstance(data_obj, dict) else None
        if status == 200 and val is not None:
            out["accessible"] = True
            out["value"] = val
            out["query"] = query
            out["args_used"] = args_clause
            out["snippet"] = json.dumps(val, sort_keys=True, default=str)[:4096]
            return out
        if not has_subfield_err and not args_clause:
            break
    return out


def _normalize_gql_field_specs(info: dict, cap: int = 8) -> list:
    """Merge `query_details` + legacy `queries` into prioritized field specs (sensitive & arg-scoped first)."""
    by_name = {}
    order = []
    for d in (info or {}).get("query_details") or []:
        if isinstance(d, dict) and d.get("name") and not str(d["name"]).startswith("__"):
            nm = str(d["name"])
            by_name[nm] = d
            if nm not in order:
                order.append(nm)
    for q in (info or {}).get("queries") or []:
        nm = str(q or "").strip()
        if nm and not nm.startswith("__") and nm not in by_name:
            by_name[nm] = {"name": nm, "args": [], "return_type": "", "return_kind": "", "scalar_fields": []}
            order.append(nm)

    def _priority(nm: str) -> tuple:
        spec = by_name[nm]
        low = nm.lower()
        is_sens = low in _GQL_SENSITIVE_FIELDS or any(h in low for h in ("user", "order", "account", "invoice", "vehicle", "profile", "admin", "payment"))
        has_id_arg = any(_gql_is_id_arg(a.get("name", "")) for a in (spec.get("args") or []))
        return (0 if (is_sens and has_id_arg) else 1 if is_sens else 2 if has_id_arg else 3, order.index(nm))

    sorted_names = sorted(order, key=_priority)
    return [by_name[nm] for nm in sorted_names[:cap]]


def _harvest_gql_seed_ids(
    primary_session: PersistentSession,
    url: str,
    field_specs: list,
    external_seed_ids: list = None,
    cancel_event=None,
) -> list:
    """Harvest primary-owned concrete IDs from zero-arg GraphQL queries & REST object IDs."""
    seeds = []
    for sid in external_seed_ids or []:
        s = str(sid).strip()
        if s and s not in seeds:
            seeds.append(s)

    zero_arg_specs = [
        sp for sp in field_specs
        if not any(a.get("required") for a in (sp.get("args") or []))
    ]
    zero_arg_specs.sort(key=lambda sp: 0 if str(sp.get("name", "")).lower() in _GQL_SEED_QUERY_HINTS else 1)

    for sp in zero_arg_specs[:4]:
        if cancel_event is not None and cancel_event.is_set():
            break
        if len(seeds) >= 8:
            break
        # Probe zero-arg collection/self query to discover real IDs owned by primary session
        plain_sp = dict(sp, args=[])
        res = _gql_probe_field(primary_session, url, plain_sp)
        if res["accessible"] and res["value"] is not None:
            for item_id in _extract_ids_from_json(res["value"]):
                if item_id not in seeds:
                    seeds.append(item_id)
    return seeds[:8]


def _extract_ids_from_urls(urls: list) -> list:
    """Extract concrete path/query object IDs from harvested URLs for cross-module ID seeding."""
    ids = []
    for u in urls or []:
        parsed = urlparse(str(u))
        for m in _ID_SEGMENT_RE.finditer(parsed.path or ""):
            val = m.group(1)
            if val not in ids:
                ids.append(val)
        for m in _ID_QUERY_RE.finditer(parsed.query or ""):
            val = m.group(2)
            if val not in ids:
                ids.append(val)
    return ids[:8]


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
    seed_ids: list = None,
    max_checks: int = 12,
    cancel_event=None,
) -> tuple:
    """Replay read-only GraphQL root queries (including argument-scoped object queries) across sessions.

    Never executes mutations (state-changing). Flags:
      - unauthenticated readability of sensitive root query fields (Broken Access Control)
      - cross-account readability of auth-enforcing fields / primary-owned IDs (GraphQL BOLA)
    Suppresses `__typename`-only false positives on zero-arg self queries.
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
        field_specs = _normalize_gql_field_specs(info, cap=8)
        if not field_specs:
            continue
        has_arg_fields = any(sp.get("args") for sp in field_specs)
        local_seeds = (
            _harvest_gql_seed_ids(primary_session, url, field_specs, external_seed_ids=seed_ids, cancel_event=cancel_event)
            if has_arg_fields
            else list(seed_ids or [])
        )

        for spec in field_specs:
            if checks >= max_checks:
                break
            if cancel_event is not None and cancel_event.is_set():
                break
            field = spec["name"]
            p = _gql_probe_field(primary_session, url, spec, seed_ids=local_seeds)
            if not p["accessible"]:
                continue
            checks += 1
            exact_query = p["query"] or ("{ %s }" % field)
            field_sig = f"{field}{p['args_used']}" if p["args_used"] else field
            sensitive = (
                str(field).lower() in _GQL_SENSITIVE_FIELDS
                or bool(p["args_used"])
                or any(h in str(field).lower() for h in ("user", "order", "account", "invoice", "vehicle", "profile", "admin"))
            )
            poc_body = json.dumps({"query": exact_query})

            if secondary_label == "unauthenticated":
                u = _gql_probe_exact(secondary_session, url, field, exact_query)
                tested.append({"url": url, "field": field_sig, "secondary": "data" if u["accessible"] else "blocked"})
                if u["accessible"] and sensitive:
                    if not p["args_used"] and _is_typename_only_value(p["value"]):
                        continue
                    sim = SequenceMatcher(None, p["snippet"], u["snippet"]).ratio() if (p["snippet"] and u["snippet"]) else 0.0
                    if sim >= 0.80 or (p["snippet"] and p["snippet"] == u["snippet"]):
                        findings.append({
                            "name": "GraphQL Broken Access Control (Sensitive Query Readable Unauthenticated)",
                            "severity": "HIGH",
                            "url": url,
                            "confidence": "firm",
                            "evidence": (
                                f"Root query '{field_sig}' returned data to an unauthenticated session "
                                f"({sim:.0%} match to the authenticated response)."
                            ),
                            "evidence_snippet": p["snippet"][:240],
                            "poc_curl": build_curl_reproducer(
                                "POST", url, headers={"Content-Type": "application/json"}, body=poc_body
                            ),
                        })
            else:
                # Zero-arg queries returning only __typename cannot prove cross-account ownership leak
                if not p["args_used"] and _is_typename_only_value(p["value"]):
                    continue
                enforces_auth = True
                if unauth_session is not None:
                    u = _gql_probe_exact(unauth_session, url, field, exact_query)
                    if u["accessible"]:
                        enforces_auth = False  # publicly readable -> not an authorization gap
                if not enforces_auth:
                    continue
                s = _gql_probe_exact(secondary_session, url, field, exact_query)
                tested.append({"url": url, "field": field_sig, "secondary": "data" if s["accessible"] else "blocked"})
                if s["accessible"]:
                    if not p["args_used"] and _is_typename_only_value(s["value"]):
                        continue
                    if _json_identities_conflict(p["value"], s["value"]):
                        continue
                    sim = SequenceMatcher(None, p["snippet"], s["snippet"]).ratio() if (p["snippet"] and s["snippet"]) else 0.0
                    if sim >= 0.80 or (p["snippet"] and p["snippet"] == s["snippet"]):
                        findings.append({
                            "name": "GraphQL Broken Object Level Authorization (BOLA)",
                            "severity": "HIGH",
                            "url": url,
                            "confidence": "confirmed",
                            "evidence": (
                                f"Secondary user read the primary user's auth-enforcing GraphQL query '{field_sig}' "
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

    seen_cookies = set()

    def _inspect_set_cookies(cookie_lines):
        nonlocal session_cookie_present
        for line in cookie_lines or []:
            name, _attrs, samesite = _parse_cookie_attrs(line)
            if not name or name in seen_cookies:
                continue
            low_name = name.lower()
            is_session = any(h in low_name for h in _CSRF_SESSION_COOKIE_HINTS)
            is_csrf = any(h in low_name for h in _CSRF_TOKEN_COOKIE_HINTS)
            if is_session and not is_csrf:
                seen_cookies.add(name)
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

    try:
        resp = primary_session.request("GET", base_url, follow_redirects=True, allow_reauth=False)
        raw_cookies = resp.get("set_cookies", []) or []
        _inspect_set_cookies(raw_cookies)
        if not raw_cookies and (cancel_event is None or not cancel_event.is_set()):
            # Authenticated sessions already sending Cookie rarely receive fresh Set-Cookie headers;
            # probe once cookieless to observe the server's session cookie SameSite attributes.
            with PersistentSession(
                timeout=primary_session.timeout,
                proxy_url=primary_session.proxy_url,
                use_cookie_jar=False,
                cancel_event=cancel_event,
            ) as fresh_sess:
                f_resp = fresh_sess.request("GET", base_url, follow_redirects=True, allow_reauth=False)
                _inspect_set_cookies(f_resp.get("set_cookies", []) or [])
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

            matched, similarity = _responses_match_protected(
                p_body, s_body, check_identity=(secondary_label != "unauthenticated")
            )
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


# =====================================================================================
# Session-Replay & Session-Fixation Verification (Isolated Probe Sessions Only)
# =====================================================================================

def _collect_session_cookies(session: PersistentSession, host: str) -> dict:
    """Return {name: value} for session-like cookies currently held by `session`."""
    out = {}
    jar = session.get_cookies(host) or {}
    for ck, cv in jar.items():
        low = str(ck).lower()
        if any(h in low for h in _CSRF_SESSION_COOKIE_HINTS) and not any(h in low for h in _CSRF_TOKEN_COOKIE_HINTS):
            if str(cv).strip():
                out[str(ck)] = str(cv).strip()
    raw_hdr = session.default_headers.get("Cookie", "")
    for chunk in str(raw_hdr).split(";"):
        if "=" in chunk:
            ck, cv = chunk.split("=", 1)
            ck = ck.strip()
            cv = cv.strip()
            low = ck.lower()
            if ck and cv and any(h in low for h in _CSRF_SESSION_COOKIE_HINTS) and not any(h in low for h in _CSRF_TOKEN_COOKIE_HINTS):
                out.setdefault(ck, cv)
    return out


def _mask_secret_value(val: str) -> str:
    s = str(val or "")
    if len(s) <= 6:
        return "***"
    return f"{s[:4]}...({len(s)} chars)"


def _profile_pre_auth_url(profile: dict, base_url: str) -> str:
    """Choose the pre-login URL to check for pre-authentication session cookies."""
    pre = str((profile or {}).get("pre_login_url") or "").strip()
    if pre:
        return pre if pre.startswith(("http://", "https://")) else urljoin(base_url, pre)
    for st in (profile or {}).get("steps") or []:
        if isinstance(st, dict) and str(st.get("method", "GET")).upper() == "GET" and st.get("url"):
            u = str(st["url"]).strip()
            return u if u.startswith(("http://", "https://")) else urljoin(base_url, u)
    login_u = str((profile or {}).get("login_url") or "").strip()
    if login_u:
        return login_u if login_u.startswith(("http://", "https://")) else urljoin(base_url, login_u)
    return base_url


def audit_session_replay(
    primary_profile: dict,
    base_url: str,
    auth_enforcing_urls: list = None,
    proxy: str = None,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
) -> tuple:
    """Verify session lifecycle hygiene safely using isolated clone sessions (never mutates primary session).

    Checks:
      1. Session Fixation: pre-auth session cookie persists unchanged after login macro execution (CWE-384).
      2. Post-Logout Session/Token Replay: when `logout_url` is configured on the profile, invokes logout
         on an isolated clone session and replays the pre-logout credentials against an auth-enforcing URL (CWE-613).
    Returns (findings, tested).
    """
    findings = []
    tested = []
    if not isinstance(primary_profile, dict) or not primary_profile:
        return findings, tested

    ptype = str(primary_profile.get("type") or ("multi_step" if primary_profile.get("steps") else "headers")).lower().strip()
    is_login_macro = ptype in ("form_login", "json_login", "multi_step", "macro")
    if not is_login_macro:
        return findings, tested

    host = urlparse(base_url).hostname or ""

    # Check 1: Session Fixation (unrotated session cookie across login boundary)
    if cancel_event is None or not cancel_event.is_set():
        pre_url = _profile_pre_auth_url(primary_profile, base_url)
        with PersistentSession(
            timeout=timeout, proxy_url=proxy, use_cookie_jar=True, cancel_event=cancel_event
        ) as fix_sess:
            try:
                fix_sess.request("GET", pre_url, follow_redirects=True, allow_reauth=False)
                pre_cookies = _collect_session_cookies(fix_sess, host)
                if pre_cookies:
                    auth_res = authenticate_session(
                        fix_sess, primary_profile, base_url, register_refresh=False, quiet=True
                    )
                    if auth_res.get("authenticated"):
                        post_cookies = _collect_session_cookies(fix_sess, host)
                        unrotated = [
                            (k, pre_cookies[k])
                            for k in pre_cookies
                            if k in post_cookies and post_cookies[k] == pre_cookies[k] and len(pre_cookies[k]) >= 6
                        ]
                        tested.append({
                            "check": "session_fixation",
                            "url": pre_url,
                            "rotated": not bool(unrotated),
                        })
                        if unrotated:
                            ck_desc = ", ".join(f"{k}={_mask_secret_value(v)}" for k, v in unrotated[:3])
                            findings.append({
                                "name": "Session Fixation (Session ID Not Rotated After Login)",
                                "severity": "HIGH",
                                "url": pre_url,
                                "confidence": "confirmed",
                                "evidence": (
                                    f"Pre-authentication session cookie remained identical after {ptype} login "
                                    f"({ck_desc}); regenerate session identifiers upon authentication."
                                ),
                            })
            except ScanCancelled:
                raise
            except Exception:
                pass

    # Check 2: Post-Logout Session/Token Replay Verification (requires explicit logout_url)
    logout_raw = str(primary_profile.get("logout_url") or "").strip()
    if logout_raw and (cancel_event is None or not cancel_event.is_set()):
        logout_url = logout_raw if logout_raw.startswith(("http://", "https://")) else urljoin(base_url, logout_raw)
        logout_method = str(primary_profile.get("logout_method", "POST")).upper()
        logout_payload = primary_profile.get("logout_payload")
        logout_headers = dict(primary_profile.get("logout_headers") or {})

        check_candidates = list(dict.fromkeys(auth_enforcing_urls or []))
        verify_raw = str(primary_profile.get("verify_url") or "").strip()
        if verify_raw:
            v_full = verify_raw if verify_raw.startswith(("http://", "https://")) else urljoin(base_url, verify_raw)
            if v_full not in check_candidates:
                check_candidates.insert(0, v_full)

        if check_candidates:
            with PersistentSession(
                timeout=timeout, proxy_url=proxy, use_cookie_jar=True, cancel_event=cancel_event
            ) as clone_sess, PersistentSession(
                timeout=timeout, proxy_url=proxy, use_cookie_jar=False, cancel_event=cancel_event
            ) as unauth_sess:
                try:
                    auth_res = authenticate_session(
                        clone_sess, primary_profile, base_url, register_refresh=False, quiet=True
                    )
                    if auth_res.get("authenticated"):
                        # Find one confirmed auth-enforcing URL on this clone session
                        chosen_url = ""
                        chosen_body = ""
                        for cu in check_candidates[:4]:
                            p_resp = clone_sess.request("GET", cu, follow_redirects=False, allow_reauth=False)
                            if p_resp["status"] != 200 or len(p_resp.get("bytes", b"")) < 8:
                                continue
                            u_resp = unauth_sess.request("GET", cu, follow_redirects=False, allow_reauth=False)
                            if u_resp["status"] == 200:
                                matched_pub, _ = _responses_match_protected(p_resp.get("body", ""), u_resp.get("body", ""))
                                if matched_pub:
                                    continue
                            chosen_url = cu
                            chosen_body = p_resp.get("body", "")
                            break

                        if chosen_url:
                            # Snapshot exact pre-logout headers + cookies before logging out the clone
                            replay_headers = dict(clone_sess.default_headers or {})
                            jar_snap = clone_sess.get_cookies(host) or {}
                            if jar_snap:
                                existing = replay_headers.get("Cookie", "")
                                pairs = {}
                                for chunk in existing.split(";"):
                                    if "=" in chunk:
                                        ck, cv = chunk.split("=", 1)
                                        pairs[ck.strip()] = cv.strip()
                                pairs.update(jar_snap)
                                replay_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in pairs.items())

                            l_body = None
                            if isinstance(logout_payload, dict):
                                l_body = json.dumps(logout_payload)
                                logout_headers.setdefault("Content-Type", "application/json")
                            elif isinstance(logout_payload, str):
                                l_body = logout_payload

                            l_resp = clone_sess.request(
                                logout_method, logout_url, headers=logout_headers or None,
                                body=l_body, follow_redirects=True, allow_reauth=False,
                            )
                            if l_resp["status"] < 500 and replay_headers:
                                with PersistentSession(
                                    timeout=timeout, proxy_url=proxy, default_headers=replay_headers,
                                    use_cookie_jar=False, cancel_event=cancel_event,
                                ) as replay_sess:
                                    r_resp = replay_sess.request("GET", chosen_url, follow_redirects=False, allow_reauth=False)
                                accepted = False
                                sim = 0.0
                                if r_resp["status"] == 200:
                                    accepted, sim = _responses_match_protected(chosen_body, r_resp.get("body", ""))
                                tested.append({
                                    "check": "post_logout_replay",
                                    "url": chosen_url,
                                    "logout_url": logout_url,
                                    "logout_status": l_resp["status"],
                                    "replay_status": r_resp["status"],
                                    "accepted": accepted,
                                })
                                if accepted:
                                    findings.append({
                                        "name": "Insufficient Session Expiration (Post-Logout Session/Token Replay Accepted)",
                                        "severity": "HIGH",
                                        "url": chosen_url,
                                        "confidence": "confirmed",
                                        "evidence": (
                                            f"Pre-logout credentials remained valid after {logout_method} {logout_url} "
                                            f"(HTTP {l_resp['status']}); replayed GET {chosen_url} returned HTTP 200 "
                                            f"({sim:.0%} match to active authenticated response)."
                                        ),
                                        "poc_curl": build_curl_reproducer("GET", chosen_url, headers=replay_headers),
                                    })
                except ScanCancelled:
                    raise
                except Exception:
                    pass

    return findings, tested


# =====================================================================================
# Passive OAuth2 / OIDC & JWKS Security Hygiene Audit (Non-Destructive GET Only)
# =====================================================================================

_OIDC_DISCOVERY_PATHS = (
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
)
_OIDC_ENDPOINT_KEYS = (
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "userinfo_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
)
_JWK_PRIVATE_FIELDS = ("d", "p", "q", "dp", "dq", "qi", "k", "oth")


def _audit_jwks_doc(jwks: dict, jwks_url: str) -> list:
    """Inspect a parsed JWKS JSON document for exposed private/symmetric keys or kid collisions."""
    findings = []
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        return findings

    leaked_priv = []
    kids = []
    for idx, key in enumerate(keys[:50]):
        if not isinstance(key, dict):
            continue
        kty = str(key.get("kty") or "").strip().lower()
        kid = str(key.get("kid") or "").strip()
        if kid:
            kids.append(kid)
        priv_cols = [f for f in _JWK_PRIVATE_FIELDS if key.get(f) not in (None, "")]
        if kty == "oct" or priv_cols:
            tag = f"key[{idx}]" + (f" (kid={kid})" if kid else "")
            reason = f"kty={kty}" if kty == "oct" else f"fields={','.join(priv_cols[:4])}"
            leaked_priv.append(f"{tag}: {reason}")

    if leaked_priv:
        findings.append({
            "name": "Private or Symmetric Key Material Exposed in Public JWKS",
            "severity": "CRITICAL",
            "url": jwks_url,
            "confidence": "confirmed",
            "evidence": (
                f"Public JWKS exposes private/symmetric key parameters ({'; '.join(leaked_priv[:3])}); "
                "anyone can forge signed tokens until keys are rotated."
            ),
            "poc_curl": build_curl_reproducer("GET", jwks_url),
        })

    if len(kids) > 1 and len(set(kids)) < len(kids):
        dupes = sorted({k for k in kids if kids.count(k) > 1})
        findings.append({
            "name": "Duplicate Key IDs ('kid') in Public JWKS",
            "severity": "LOW",
            "url": jwks_url,
            "confidence": "firm",
            "evidence": (
                f"JWKS publishes duplicate 'kid' value(s): {', '.join(dupes[:4])}; "
                "use unique key IDs to prevent verification ambiguity."
            ),
            "poc_curl": build_curl_reproducer("GET", jwks_url),
        })

    return findings


def audit_oauth_oidc(
    session: PersistentSession,
    base_url: str,
    cancel_event=None,
) -> tuple:
    """Passively discover OAuth2 / OIDC metadata & JWKS and audit against RFC 9700 / OAuth 2.1 hygiene.

    Performs read-only GET probes against `.well-known/openid-configuration`,
    `.well-known/oauth-authorization-server`, and advertised / default `jwks.json`.
    Returns (findings, checked_urls).
    """
    findings = []
    checked = []
    parsed_base = urlparse(base_url)
    origin = f"{parsed_base.scheme}://{parsed_base.netloc}"
    hdrs = {"Accept": "application/json"}

    seen_metadata_hashes = set()
    jwks_urls = []

    for path in _OIDC_DISCOVERY_PATHS:
        if cancel_event is not None and cancel_event.is_set():
            break
        disc_url = urljoin(origin + "/", path.lstrip("/"))
        try:
            resp = session.request("GET", disc_url, headers=hdrs, follow_redirects=False, allow_reauth=False)
        except ScanCancelled:
            raise
        except Exception:
            continue
        if resp["status"] != 200 or not (resp.get("body") or "").lstrip().startswith("{"):
            continue
        try:
            meta = json.loads(resp["body"])
        except Exception:
            continue
        if not isinstance(meta, dict):
            continue
        if not any(k in meta for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")):
            continue

        checked.append(disc_url)
        sig = json.dumps(meta, sort_keys=True, default=str)
        if sig in seen_metadata_hashes:
            continue
        seen_metadata_hashes.add(sig)

        # 1. alg:none advertised in OIDC signing algorithm lists
        alg_fields = (
            "id_token_signing_alg_values_supported",
            "userinfo_signing_alg_values_supported",
            "token_endpoint_auth_signing_alg_values_supported",
        )
        none_fields = [
            af for af in alg_fields
            if isinstance(meta.get(af), list) and any(str(a).strip().lower() == "none" for a in meta[af])
        ]
        if none_fields:
            findings.append({
                "name": "OIDC Discovery Advertises Unsigned JWT Algorithm ('none')",
                "severity": "CRITICAL",
                "url": disc_url,
                "confidence": "confirmed",
                "evidence": f"OIDC metadata lists 'none' in {', '.join(none_fields)}; disable unsigned token algorithms.",
                "poc_curl": build_curl_reproducer("GET", disc_url),
            })

        # 2. Legacy Implicit Flow enabled (response_types_supported contains 'token')
        resp_types = [str(rt).strip().lower() for rt in (meta.get("response_types_supported") or []) if rt]
        implicit_types = [rt for rt in resp_types if "token" in rt.split()]
        if implicit_types:
            findings.append({
                "name": "OAuth2 / OIDC Legacy Implicit Flow Enabled",
                "severity": "MEDIUM",
                "url": disc_url,
                "confidence": "confirmed",
                "evidence": (
                    f"Discovery advertises deprecated implicit response_type(s): {', '.join(implicit_types[:4])}. "
                    "Migrate to Authorization Code Flow with PKCE (RFC 9700 / OAuth 2.1)."
                ),
                "poc_curl": build_curl_reproducer("GET", disc_url),
            })

        # 3. PKCE S256 support / plain method check (when authorization code flow is enabled)
        supports_code = any("code" in rt.split() for rt in resp_types) or bool(meta.get("authorization_endpoint"))
        pkce_methods = meta.get("code_challenge_methods_supported")
        if supports_code:
            if not isinstance(pkce_methods, list) or not pkce_methods:
                findings.append({
                    "name": "OAuth2 / OIDC Missing PKCE Support Advertisement",
                    "severity": "MEDIUM",
                    "url": disc_url,
                    "confidence": "firm",
                    "evidence": (
                        "Authorization server omits 'code_challenge_methods_supported'; "
                        "enforce PKCE with S256 to protect authorization codes against interception."
                    ),
                    "poc_curl": build_curl_reproducer("GET", disc_url),
                })
            else:
                norm_pkce = [str(m).strip().lower() for m in pkce_methods if m]
                if "s256" not in norm_pkce:
                    findings.append({
                        "name": "OAuth2 / OIDC Weak PKCE Policy (S256 Not Supported)",
                        "severity": "MEDIUM",
                        "url": disc_url,
                        "confidence": "confirmed",
                        "evidence": f"code_challenge_methods_supported={pkce_methods} omits S256.",
                        "poc_curl": build_curl_reproducer("GET", disc_url),
                    })
                elif "plain" in norm_pkce:
                    findings.append({
                        "name": "OAuth2 / OIDC Weak PKCE 'plain' Method Allowed",
                        "severity": "LOW",
                        "url": disc_url,
                        "confidence": "confirmed",
                        "evidence": (
                            f"code_challenge_methods_supported={pkce_methods} permits downgrade to 'plain'; "
                            "restrict PKCE strictly to 'S256'."
                        ),
                        "poc_curl": build_curl_reproducer("GET", disc_url),
                    })

        # 4. Cleartext HTTP endpoints advertised under an HTTPS issuer
        issuer = str(meta.get("issuer") or "").strip()
        is_https_issuer = issuer.lower().startswith("https://") or parsed_base.scheme.lower() == "https"
        if is_https_issuer:
            cleartext_eps = []
            for ek in _OIDC_ENDPOINT_KEYS:
                ev = str(meta.get(ek) or "").strip()
                if ev.lower().startswith("http://"):
                    cleartext_eps.append(f"{ek}={ev}")
            if cleartext_eps:
                findings.append({
                    "name": "OAuth2 / OIDC Cleartext HTTP Endpoint on HTTPS Issuer",
                    "severity": "HIGH",
                    "url": disc_url,
                    "confidence": "confirmed",
                    "evidence": f"HTTPS issuer advertises cleartext endpoint(s): {', '.join(cleartext_eps[:3])}.",
                    "cwe": "CWE-319",
                    "poc_curl": build_curl_reproducer("GET", disc_url),
                })

        # 5. Deprecated ROPC ('password') grant enabled
        grants = [str(g).strip().lower() for g in (meta.get("grant_types_supported") or []) if g]
        if "password" in grants:
            findings.append({
                "name": "OAuth2 Legacy Password (ROPC) Grant Enabled",
                "severity": "LOW",
                "url": disc_url,
                "confidence": "confirmed",
                "evidence": (
                    "grant_types_supported includes deprecated 'password' (ROPC) grant; "
                    "disable per RFC 9700 / OAuth 2.1 to avoid raw credential handling by clients."
                ),
                "poc_curl": build_curl_reproducer("GET", disc_url),
            })

        jwks_uri = str(meta.get("jwks_uri") or "").strip()
        if jwks_uri and jwks_uri not in jwks_urls:
            # Stay on the same host (avoid SSRF to unrelated third-party hosts during passive audit)
            jp = urlparse(jwks_uri)
            if not jp.netloc or (jp.hostname or "").lower() == (parsed_base.hostname or "").lower():
                jwks_urls.append(jwks_uri if jp.scheme else urljoin(origin + "/", jwks_uri.lstrip("/")))

    default_jwks = urljoin(origin + "/", ".well-known/jwks.json")
    if default_jwks not in jwks_urls:
        jwks_urls.append(default_jwks)

    seen_jwks_hashes = set()
    for jwks_url in jwks_urls[:2]:
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            jresp = session.request("GET", jwks_url, headers=hdrs, follow_redirects=False, allow_reauth=False)
        except ScanCancelled:
            raise
        except Exception:
            continue
        if jresp["status"] == 200 and (jresp.get("body") or "").lstrip().startswith("{"):
            try:
                jdoc = json.loads(jresp["body"])
            except Exception:
                continue
            if isinstance(jdoc, dict) and isinstance(jdoc.get("keys"), list):
                jsig = json.dumps(jdoc, sort_keys=True, default=str)
                if jsig in seen_jwks_hashes:
                    continue
                seen_jwks_hashes.add(jsig)
                checked.append(jwks_url)
                findings.extend(_audit_jwks_doc(jdoc, jwks_url))

    return findings, checked


_BOPLA_HIGH_KEYS = frozenset({
    "password", "passwd", "passwordhash", "hashedpassword", "pwdhash", "passhash",
    "totpsecret", "mfasecret", "twofactorsecret", "otpsecret", "2fasecret",
    "privatekey", "clientsecret", "apisecret", "secretkey", "signingkey",
    "recoverycodes", "backupcodes", "resettoken", "passwordresettoken",
    "ssn", "socialsecurity", "socialsecuritynumber", "creditcard", "cardnumber", "cvv", "cvc",
})
_BOPLA_MED_KEYS = frozenset({
    "salt", "passwordsalt", "securityanswer", "secretanswer",
    "internalnotes", "adminnotes", "bankaccount", "iban", "routingnumber",
})
_BOPLA_REDACTED_MARKERS = frozenset({
    "", "none", "null", "n/a", "na", "redacted", "<redacted>", "[redacted]",
    "hidden", "masked", "changeme", "placeholder", "example",
})
_BOPLA_URL_HINTS = (
    "/api/", "/rest/", "/v1/", "/v2/", "/v3/", "/me", "/profile",
    "/user", "/users", "/account", "/accounts", "/whoami", "/order", "/orders", "/admin",
)


def _is_meaningful_sensitive_val(val) -> bool:
    """Return True if a JSON property value carries non-empty, non-redacted sensitive data (not a schema def)."""
    if val is None or isinstance(val, bool):
        return False
    if isinstance(val, dict):
        # Ignore JSON Schema / OpenAPI property descriptors like {"type": "string", "format": "password"}
        if "type" in val and set(val.keys()) <= {"type", "format", "description", "example", "nullable", "minLength", "maxLength", "default"}:
            return False
        return bool(val)
    if isinstance(val, list):
        return any(_is_meaningful_sensitive_val(x) for x in val[:5])
    s = str(val).strip()
    low = s.lower()
    if low in _BOPLA_REDACTED_MARKERS:
        return False
    if set(s) <= {"*", "•", "x", "X", "-"}:
        return False
    return len(s) >= 2


def scan_json_excessive_exposure(data, max_depth: int = 5) -> list:
    """Recursively scan parsed JSON API payload for API3:2023 Excessive Data Exposure (BOPLA) properties."""
    if isinstance(data, dict) and any(k in data for k in ("openapi", "swagger", "$schema")):
        return []

    hits = []
    seen_paths = set()

    def _walk(node, path: str, depth: int):
        if depth > max_depth or len(hits) >= 12:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                key_str = str(k)
                norm = re.sub(r"[^a-z0-9]", "", key_str.lower())
                child_path = f"{path}.{key_str}" if path else key_str
                if norm in _BOPLA_HIGH_KEYS and _is_meaningful_sensitive_val(v):
                    if child_path not in seen_paths:
                        seen_paths.add(child_path)
                        hits.append({"path": child_path, "key": key_str, "severity": "HIGH"})
                    continue
                if norm in _BOPLA_MED_KEYS and _is_meaningful_sensitive_val(v):
                    if child_path not in seen_paths:
                        seen_paths.add(child_path)
                        hits.append({"path": child_path, "key": key_str, "severity": "MEDIUM"})
                    continue
                if isinstance(v, (dict, list)):
                    _walk(v, child_path, depth + 1)
        elif isinstance(node, list):
            for idx, item in enumerate(node[:5]):
                if isinstance(item, (dict, list)):
                    _walk(item, f"{path}[{idx}]" if path else f"[{idx}]", depth + 1)

    _walk(data, "", 0)
    return hits


def audit_excessive_data_exposure(
    session: PersistentSession,
    candidate_urls: list,
    base_url: str,
    max_checks: int = 12,
    cancel_event=None,
) -> tuple:
    """Inspect discovered JSON API responses for leaked sensitive internal/credential properties (API3:2023 BOPLA)."""
    findings = []
    checked = []
    if not candidate_urls:
        return findings, checked

    parsed_base = urlparse(base_url)
    target_host = (parsed_base.hostname or "").lower()

    def _priority(u: str) -> tuple:
        p = urlparse(u).path.lower()
        is_user = any(tok in p for tok in ("/me", "/whoami", "/profile", "/user", "/account"))
        is_api = any(tok in p for tok in _BOPLA_URL_HINTS)
        return (0 if is_user else 1 if is_api else 2, u)

    filtered = []
    seen_u = set()
    for u in sorted(candidate_urls, key=_priority):
        u_clean = str(u or "").strip()
        if not u_clean or u_clean in seen_u:
            continue
        pu = urlparse(u_clean)
        if pu.scheme not in ("http", "https"):
            continue
        if target_host and (pu.hostname or "").lower() != target_host:
            continue
        low_path = (pu.path or "").lower()
        if any(low_path.endswith(ext) for ext in (".js", ".mjs", ".css", ".png", ".jpg", ".svg", ".ico", ".map", ".yaml", ".yml")):
            continue
        if any(tok in low_path for tok in ("openapi", "swagger", "api-docs", "well-known", "logout")):
            continue
        if not any(tok in low_path for tok in _BOPLA_URL_HINTS):
            continue
        seen_u.add(u_clean)
        filtered.append(u_clean)

    hdrs = {"Accept": "application/json"}
    for u in filtered[:max_checks]:
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            resp = session.request("GET", u, headers=hdrs, follow_redirects=False, allow_reauth=False)
        except ScanCancelled:
            raise
        except Exception:
            continue
        body = (resp.get("body") or "").lstrip()
        if resp["status"] != 200 or not body.startswith(("{", "[")):
            continue
        try:
            parsed = json.loads(body)
        except Exception:
            continue
        checked.append(u)
        hits = scan_json_excessive_exposure(parsed)
        if not hits:
            continue
        top_sev = "HIGH" if any(h["severity"] == "HIGH" for h in hits) else "MEDIUM"
        field_paths = ", ".join(h["path"] for h in hits[:6])
        findings.append({
            "name": "API Excessive Data Exposure (BOPLA / Sensitive Properties)",
            "severity": top_sev,
            "url": u,
            "confidence": "confirmed",
            "cwe": "CWE-213",
            "evidence": (
                f"JSON API response exposes {len(hits)} sensitive internal/credential property field(s): "
                f"{field_paths} (values redacted)."
            ),
            "poc_curl": build_curl_reproducer("GET", u, headers=session.default_headers),
        })

    return findings, checked


def run_auth_audit(
    target_url: str,
    primary_session: PersistentSession = None,
    primary_profile: dict = None,
    secondary_profile: dict = None,
    candidate_urls: list = None,
    observed_tokens: list = None,
    api_endpoints: list = None,
    resource_templates: list = None,
    write_operations: list = None,
    test_write_methods: bool = False,
    graphql_endpoints: list = None,
    csrf_active: bool = False,
    session_replay: bool = False,
    proxy: str = None,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
) -> dict:
    """Main runner for Module 12: JWT Hygiene, Active JWT Proof, OAuth2/OIDC/JWKS, BOPLA, BOLA/IDOR, GraphQL AuthZ, CSRF & Session Replay."""
    target_url = normalize_url(target_url)
    print_info(f"Auditing Authentication, JWT Hygiene & Access Control on: {Colors.BOLD}{target_url}{Colors.RESET}")

    findings = []
    jwt_checked = 0
    jwt_active_tested = 0
    diff_tested = []
    bola_tested = []
    gql_tested_count = 0
    csrf_tested = []
    replay_tested = []
    oidc_checked = []
    bopla_checked = []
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

                    obj_urls = []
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

                    if graphql_endpoints:
                        gql_seed_ids = _extract_ids_from_urls(list(obj_urls) + list(candidate_urls or []))
                        gql_findings, gql_tested = audit_graphql_authz(
                            p_sess,
                            s_sess,
                            graphql_endpoints,
                            unauth_session=unauth_ctx,
                            secondary_label=sec_label,
                            seed_ids=gql_seed_ids,
                            cancel_event=cancel_event,
                        )
                        findings.extend(gql_findings)
                        gql_tested_count = len(gql_tested)
                finally:
                    if unauth_ctx is not None:
                        unauth_ctx.close()
        elif not has_primary_auth:
            print_info("No primary auth headers/profile active — skipping differential access-control replay.")

        # Passive OAuth2 / OIDC Discovery & JWKS Security Hygiene Audit (non-destructive GET)
        oidc_findings, oidc_checked = audit_oauth_oidc(p_sess, target_url, cancel_event=cancel_event)
        findings.extend(oidc_findings)

        # API3:2023 Excessive Data Exposure (BOPLA / Sensitive Properties) JSON response check
        bopla_urls = list(dict.fromkeys(list(api_endpoints or []) + list(candidate_urls or [])))
        if bopla_urls:
            bopla_findings, bopla_checked = audit_excessive_data_exposure(
                p_sess, bopla_urls, target_url, cancel_event=cancel_event
            )
            findings.extend(bopla_findings)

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

        # Session Fixation & Post-Logout Session/Token Replay verification (isolated probe sessions)
        should_check_replay = bool(
            primary_profile
            and (
                session_replay
                or primary_profile.get("logout_url")
                or primary_profile.get("session_replay")
            )
        )
        if should_check_replay:
            replay_findings, replay_tested = audit_session_replay(
                primary_profile,
                target_url,
                auth_enforcing_urls=auth_enforcing_urls,
                proxy=proxy,
                timeout=timeout,
                cancel_event=cancel_event,
            )
            findings.extend(replay_findings)

    if findings:
        rows = [[f["severity"], f["name"], f.get("url") or f.get("location", "-"), f["evidence"][:48]] for f in findings]
        print_table(["Severity", "Auth / Access Control Finding", "Location", "Evidence"], rows)
        for f in findings:
            fn = print_danger if f["severity"] in ("CRITICAL", "HIGH") else print_warning
            fn(f"[{f['severity']}] {f['name']} @ {f.get('url') or f.get('location', '-')}")
    else:
        print_success(
            f"Auth audit complete ({jwt_checked} JWT checked, {jwt_active_tested} active JWT probes, "
            f"{len(oidc_checked)} OIDC/JWKS docs, {len(bopla_checked)} BOPLA JSON checks, "
            f"{len(diff_tested)} endpoints replayed, {len(bola_tested)} BOLA probes, "
            f"{gql_tested_count} GraphQL AuthZ probes, {len(csrf_tested)} CSRF probes, "
            f"{len(replay_tested)} session replay checks): no issues flagged."
        )

    return {
        "jwt_tokens_checked": jwt_checked,
        "jwt_active_tested": jwt_active_tested,
        "oauth_oidc_checked": len(oidc_checked),
        "bopla_checked": len(bopla_checked),
        "differential_endpoints_tested": len(diff_tested),
        "differential_results": diff_tested,
        "bola_tested": len(bola_tested),
        "graphql_authz_tested": gql_tested_count,
        "csrf_tested": len(csrf_tested),
        "session_replay_tested": len(replay_tested),
        "findings": findings,
    }
