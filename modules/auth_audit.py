"""
Authentication, JWT Hygiene & Access-Control Differential Audit Module (Module 12).
Pure Python standard library.

Covers:
1. Passive JWT Hygiene Audit (header algorithm safety, missing exp/iss/aud, excessive TTL,
   sensitive claims stored in unencrypted payloads)
2. Access-Control Differential Audit (OWASP API1 / A01 Broken Access Control):
   Replays discovered sensitive/API endpoints under primary authenticated session vs an
   unauthenticated (or lower-privilege secondary) session and detects endpoints that expose
   identical protected content without enforcing authorization.
"""

import json
import time
import uuid
import base64
from difflib import SequenceMatcher
from urllib.parse import urlparse, urljoin

from core.config import DEFAULT_TIMEOUT
from core.concurrency import ScanCancelled
from core.http_client import PersistentSession, managed_session, normalize_url, build_curl_reproducer
from core.auth import authenticate_session, extract_bearer_or_jwt_tokens
from core.ui import print_info, print_success, print_warning, print_danger, print_table, Colors

SENSITIVE_JWT_CLAIMS = {
    "password", "passwd", "pwd", "secret", "api_key", "apikey",
    "private_key", "ssn", "credit_card", "card_number", "cvv",
}

PROTECTED_PATH_HINTS = (
    "/api/", "/v1/", "/v2/", "/v3/", "/admin", "/account", "/profile",
    "/user", "/users", "/order", "/orders", "/invoice", "/billing",
    "/settings", "/dashboard", "/internal", "/private", "/me",
)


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
    elif alg.upper() in ("HS256", "HS384", "HS512") and not header.get("kid"):
        # Informational note only when paired with other weaknesses; keep signal high
        pass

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
    """Return (is_json, sorted_json_keys_tuple, snippet) for structural response comparison."""
    text = (body or "").strip()
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return True, tuple(sorted(obj.keys())), text[:2048]
        except Exception:
            pass
    return False, (), text[:2048]


def _is_candidate_protected(url: str) -> bool:
    path = (urlparse(url).path or "/").lower()
    return any(h in path for h in PROTECTED_PATH_HINTS)


def audit_access_control_diff(
    primary_session: PersistentSession,
    secondary_session: PersistentSession,
    base_url: str,
    candidate_urls: list,
    secondary_label: str = "unauthenticated",
    max_checks: int = 20,
    cancel_event=None,
) -> tuple:
    """Replay candidate endpoints under primary vs secondary sessions to detect missing authz checks."""
    findings = []
    tested = []

    # Calibrate Soft-404 / login-fallback on secondary session to avoid false positives
    baseline_body = ""
    try:
        probe = urljoin(base_url, f"/ws_authz_calib_{uuid.uuid4().hex[:10]}")
        b_resp = secondary_session.request("GET", probe, follow_redirects=False)
        if b_resp["status"] == 200:
            baseline_body = b_resp.get("body", "")[:2048]
    except Exception:
        pass

    targets = [u for u in dict.fromkeys(candidate_urls or []) if _is_candidate_protected(u)][:max_checks]

    for url in targets:
        if cancel_event is not None and cancel_event.is_set():
            break
        try:
            p_resp = primary_session.request("GET", url, follow_redirects=False)
            if p_resp["status"] != 200 or len(p_resp.get("bytes", b"")) < 16:
                continue

            s_resp = secondary_session.request("GET", url, follow_redirects=False)
            tested.append({"url": url, "primary_status": p_resp["status"], "secondary_status": s_resp["status"]})

            if s_resp["status"] != 200:
                continue  # Properly denied (401/403/302/404)

            p_body = p_resp.get("body", "")
            s_body = s_resp.get("body", "")

            # Skip if secondary response looks like the Soft-404 fallback page
            if baseline_body and SequenceMatcher(None, baseline_body, s_body[:2048]).ratio() >= 0.85:
                continue

            p_is_json, p_keys, p_snip = _body_signature(p_body)
            s_is_json, s_keys, s_snip = _body_signature(s_body)

            similarity = SequenceMatcher(None, p_snip, s_snip).ratio() if (p_snip and s_snip) else 0.0
            same_json_schema = p_is_json and s_is_json and bool(p_keys) and p_keys == s_keys

            if similarity >= 0.88 or (same_json_schema and similarity >= 0.65):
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
            break
        except Exception:
            continue

    return findings, tested


def run_auth_audit(
    target_url: str,
    primary_session: PersistentSession = None,
    secondary_profile: dict = None,
    candidate_urls: list = None,
    observed_tokens: list = None,
    proxy: str = None,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
) -> dict:
    """Main runner for Module 12: JWT Hygiene & Access-Control Differential Audit."""
    target_url = normalize_url(target_url)
    print_info(f"Auditing Authentication, JWT Hygiene & Access Control on: {Colors.BOLD}{target_url}{Colors.RESET}")

    findings = []
    jwt_checked = 0
    diff_tested = []

    with managed_session(primary_session, timeout=timeout, proxy_url=proxy, cancel_event=cancel_event) as p_sess:
        # 1. Harvest & audit JWTs from active session headers/cookies + caller-supplied tokens
        tokens = list(observed_tokens or [])
        tokens.extend(extract_bearer_or_jwt_tokens(p_sess.default_headers, p_sess.get_cookies()))
        seen_toks = set()
        for item in tokens:
            tok = item.get("token", "") if isinstance(item, dict) else str(item)
            src = item.get("source", "Session") if isinstance(item, dict) else "Discovered"
            if not tok or tok in seen_toks:
                continue
            seen_toks.add(tok)
            jwt_checked += 1
            findings.extend(audit_jwt_token(tok, source=src))

        # 2. Access-control differential audit (only meaningful when primary has auth credentials
        #    or a secondary profile is explicitly supplied)
        has_primary_auth = bool(p_sess.default_headers or p_sess.get_cookies())
        if (has_primary_auth or secondary_profile) and candidate_urls:
            sec_label = "secondary-role" if secondary_profile else "unauthenticated"
            with PersistentSession(
                timeout=timeout, proxy_url=proxy, use_cookie_jar=True, cancel_event=cancel_event
            ) as s_sess:
                if secondary_profile:
                    authenticate_session(s_sess, secondary_profile, target_url)
                diff_findings, diff_tested = audit_access_control_diff(
                    p_sess, s_sess, target_url, candidate_urls,
                    secondary_label=sec_label, cancel_event=cancel_event,
                )
                findings.extend(diff_findings)
        elif not has_primary_auth:
            print_info("No primary auth headers/profile active — skipping differential access-control replay.")

    if findings:
        rows = [[f["severity"], f["name"], f.get("url") or f.get("location", "-"), f["evidence"][:48]] for f in findings]
        print("\n")
        print_table(["Severity", "Auth / Access Control Finding", "Location", "Evidence"], rows)
        for f in findings:
            fn = print_danger if f["severity"] in ("CRITICAL", "HIGH") else print_warning
            fn(f"[{f['severity']}] {f['name']} @ {f.get('url') or f.get('location', '-')}")
    else:
        print_success(f"Auth audit complete ({jwt_checked} JWT checked, {len(diff_tested)} endpoints replayed): no issues flagged.")

    return {
        "jwt_tokens_checked": jwt_checked,
        "differential_endpoints_tested": len(diff_tested),
        "differential_results": diff_tested,
        "findings": findings,
    }
