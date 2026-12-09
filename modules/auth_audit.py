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

    # Optional BFLA write-method authorization check (explicit opt-in via --authz-write-probes)
    if test_write_methods and write_operations:
        for op in write_operations[:15]:
            if cancel_event is not None and cancel_event.is_set():
                break
            method = str(op.get("method", "POST")).upper()
            url = op.get("url", "")
            raw_path = str(op.get("raw_path") or url).lower()
            if not url or any(pub in raw_path for pub in ("login", "register", "signup", "logout", "token")):
                continue
            try:
                hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
                s_resp = secondary_session.request(
                    method, url, headers=hdrs, body="{}", follow_redirects=False, allow_reauth=False
                )
                tested.append({"url": url, "method": method, "primary_status": "-", "secondary_status": s_resp["status"]})
                if s_resp["status"] in (200, 201, 204, 400, 422):
                    sev = "HIGH" if s_resp["status"] in (200, 201, 204) else "MEDIUM"
                    findings.append({
                        "name": f"Broken Function Level Authorization (BFLA - {method} {secondary_label})",
                        "severity": sev,
                        "url": url,
                        "confidence": "confirmed" if s_resp["status"] in (200, 201, 204) else "likely",
                        "evidence": (
                            f"Write endpoint {method} {url} responded HTTP {s_resp['status']} to {secondary_label} "
                            "probe '{}' instead of rejecting with 401/403."
                        ),
                        "poc_curl": build_curl_reproducer(
                            method, url, headers={**secondary_session.default_headers, **hdrs}, body="{}"
                        ),
                    })
            except ScanCancelled:
                raise
            except Exception:
                continue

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
        has_candidates = bool(candidate_urls or api_endpoints or write_operations or resource_templates)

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
            f"{len(diff_tested)} endpoints replayed, {len(bola_tested)} BOLA probes): no issues flagged."
        )

    return {
        "jwt_tokens_checked": jwt_checked,
        "jwt_active_tested": jwt_active_tested,
        "differential_endpoints_tested": len(diff_tested),
        "differential_results": diff_tested,
        "bola_tested": len(bola_tested),
        "findings": findings,
    }
