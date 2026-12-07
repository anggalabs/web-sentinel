"""
Declarative Authentication Profile & Session Macro Engine (Pure Standard Library).

Supports:
- `headers` / `bearer` / `basic` static authentication profiles
- `form_login` (application/x-www-form-urlencoded) & `json_login` (application/json)
  automated login flows with optional pre-login anti-CSRF token extraction (`pre_login_url`),
  cookie harvesting, and JSON access token extraction (`token_json_path`)
- Automatic session refresh on HTTP 401 (`refresh_url` or login macro re-execution)
- Optional `verify_url` + `verify_indicator` health check
- Dual-context usage (primary vs secondary/unauthenticated) for Access-Control & BOLA audits
"""

import base64
import json
import os
import re
from urllib.parse import urlencode, urljoin, urlparse

from core.http_client import PersistentSession, _parse_cookie_pairs
from core.ui import print_info, print_success, print_warning

_INPUT_TAG_RE = re.compile(r"<input\b([^>]+)>", re.I)
_ATTR_NAME_RE = re.compile(r"""name\s*=\s*["']([^"']+)["']""", re.I)
_ATTR_VALUE_RE = re.compile(r"""value\s*=\s*["']([^"']*)["']""", re.I)
_META_CSRF_RE = re.compile(
    r"""<meta\b[^>]*name\s*=\s*["'](?:csrf-token|_csrf|xsrf-token)["'][^>]*content\s*=\s*["']([^"']+)["']""",
    re.I,
)
_CSRF_NAME_HINTS = ("csrf", "xsrf", "_token", "authenticity_token", "__requestverificationtoken", "nonce", "antiforgery")


def load_auth_profile(source) -> dict:
    """Load an auth profile from a JSON file path or accept an already-parsed dict."""
    if not source:
        return {}
    if isinstance(source, dict):
        return dict(source)
    path = os.path.expanduser(str(source))
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Auth profile tidak ditemukan: {source}")
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("Auth profile harus berupa objek JSON.")
    return data


def _extract_json_path(obj, dotted_path: str):
    """Extract a nested value from a JSON object using dot notation (e.g. 'data.token')."""
    if not dotted_path:
        return None
    cur = obj
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def extract_csrf_token(html_body: str, csrf_regex: str = None, csrf_field: str = None) -> tuple:
    """Extract an anti-CSRF token (field_name, token_value) from a pre-login HTML/JSON page."""
    if not html_body:
        return None, None
    if csrf_regex:
        try:
            m = re.search(csrf_regex, html_body, re.I)
            if m:
                val = m.group(1) if m.lastindex else m.group(0)
                return (csrf_field or "csrf_token"), val.strip()
        except re.error:
            pass

    for m in _INPUT_TAG_RE.finditer(html_body):
        attrs = m.group(1)
        nm = _ATTR_NAME_RE.search(attrs)
        vm = _ATTR_VALUE_RE.search(attrs)
        if not nm or not vm:
            continue
        name = nm.group(1).strip()
        val = vm.group(1).strip()
        if not val:
            continue
        if csrf_field and name == csrf_field:
            return name, val
        if any(hint in name.lower() for hint in _CSRF_NAME_HINTS):
            return name, val

    meta_m = _META_CSRF_RE.search(html_body)
    if meta_m:
        return (csrf_field or "csrf_token"), meta_m.group(1).strip()

    return None, None


def extract_bearer_or_jwt_tokens(headers: dict = None, cookies: dict = None) -> list:
    """Harvest JWT-shaped strings from active headers and cookies for passive JWT hygiene auditing."""
    tokens = []
    seen = set()

    def _maybe_add(val: str, source: str):
        v = str(val or "").strip()
        if v.lower().startswith("bearer "):
            v = v[7:].strip()
        if v.count(".") == 2 and v.startswith("eyJ") and len(v) > 25 and v not in seen:
            seen.add(v)
            tokens.append({"token": v, "source": source})

    for k, v in (headers or {}).items():
        if str(k).lower() == "cookie":
            for chunk in str(v).split(";"):
                if "=" in chunk:
                    ck, cv = chunk.split("=", 1)
                    _maybe_add(cv, f"Cookie:{ck.strip()}")
        else:
            _maybe_add(v, f"Header:{k}")

    for host_cookies in (cookies or {}).values():
        if isinstance(host_cookies, dict):
            for ck, cv in host_cookies.items():
                _maybe_add(cv, f"CookieJar:{ck}")
    return tokens


def _apply_extracted_token(session: PersistentSession, profile: dict, resp: dict, token_path_key: str = "token_json_path"):
    """Extract token from JSON response body and bind to session default_headers."""
    tok_path = profile.get(token_path_key) or profile.get("token_json_path")
    if not tok_path or not resp.get("body"):
        return False
    try:
        parsed_body = json.loads(resp["body"])
        extracted_tok = _extract_json_path(parsed_body, tok_path)
        if extracted_tok:
            prefix = str(profile.get("token_prefix", "Bearer")).strip()
            hdr_name = str(profile.get("token_header", "Authorization")).strip()
            session.default_headers[hdr_name] = f"{prefix} {extracted_tok}".strip() if prefix else str(extracted_tok)
            return True
    except Exception as exc:
        print_warning(f"Gagal mengekstrak token dari '{tok_path}': {exc}")
    return False


def refresh_session_profile(session: PersistentSession, profile: dict, base_url: str) -> bool:
    """Refresh an expired session using `refresh_url` or by re-running the login macro."""
    if not profile:
        return False

    refresh_url = str(profile.get("refresh_url") or "").strip()
    if refresh_url:
        full_refresh = refresh_url if refresh_url.startswith(("http://", "https://")) else urljoin(base_url, refresh_url)
        method = str(profile.get("refresh_method", "POST")).upper()
        payload = profile.get("refresh_payload") or {}
        req_headers = dict(profile.get("headers") or {})
        req_headers.setdefault("Content-Type", "application/json")
        req_headers.setdefault("Accept", "application/json")
        try:
            resp = session.request(
                method,
                full_refresh,
                headers=req_headers,
                body=json.dumps(payload) if payload else None,
                follow_redirects=True,
                allow_reauth=False,
            )
            if resp["status"] < 400:
                _apply_extracted_token(session, profile, resp, token_path_key="refresh_token_json_path")
                host = urlparse(base_url).hostname or ""
                jar = session.get_cookies(host)
                if jar and "Cookie" in session.default_headers:
                    merged = _parse_cookie_pairs(session.default_headers.get("Cookie", ""))
                    merged.update(jar)
                    session.default_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in merged.items())
                return True
        except Exception:
            return False
        return False

    ptype = str(profile.get("type", "headers")).lower().strip()
    if ptype in ("form_login", "json_login"):
        res = authenticate_session(session, profile, base_url, register_refresh=False, quiet=True)
        return bool(res.get("authenticated"))
    return False


def authenticate_session(
    session: PersistentSession,
    profile: dict,
    base_url: str,
    register_refresh: bool = True,
    quiet: bool = False,
) -> dict:
    """Apply an auth profile (static headers/basic/bearer or login macro) to `session`.

    Returns dict: {"authenticated": bool, "type": str, "detail": str, "tokens": list}
    """
    if not profile:
        return {"authenticated": False, "type": "none", "detail": "No auth profile configured", "tokens": []}

    ptype = str(profile.get("type", "headers")).lower().strip()
    extra_headers = dict(profile.get("headers") or {})

    if ptype == "basic":
        user = str(profile.get("username", ""))
        pwd = str(profile.get("password", ""))
        b64 = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        extra_headers["Authorization"] = f"Basic {b64}"
        session.default_headers.update(extra_headers)

    elif ptype == "bearer":
        tok = str(profile.get("token", "")).strip()
        if tok:
            prefix = str(profile.get("token_prefix", "Bearer")).strip()
            header_name = str(profile.get("token_header", "Authorization")).strip()
            extra_headers[header_name] = f"{prefix} {tok}".strip() if prefix else tok
        session.default_headers.update(extra_headers)

    elif ptype == "headers":
        if profile.get("cookie"):
            extra_headers["Cookie"] = str(profile["cookie"])
        session.default_headers.update(extra_headers)

    elif ptype in ("form_login", "json_login"):
        login_url = str(profile.get("login_url") or "")
        if not login_url:
            return {"authenticated": False, "type": ptype, "detail": "Missing 'login_url' in auth profile", "tokens": []}
        full_login = login_url if login_url.startswith(("http://", "https://")) else urljoin(base_url, login_url)
        method = str(profile.get("method", "POST")).upper()
        payload_data = dict(profile.get("payload") or profile.get("credentials") or {})
        req_headers = dict(extra_headers)

        # Optional pre-login page GET for anti-CSRF cookie + form/meta token extraction
        pre_login_url = str(profile.get("pre_login_url") or "").strip()
        if pre_login_url:
            full_pre = pre_login_url if pre_login_url.startswith(("http://", "https://")) else urljoin(base_url, pre_login_url)
            try:
                pre_resp = session.request("GET", full_pre, follow_redirects=True, allow_reauth=False)
                if pre_resp["status"] < 400 and pre_resp.get("body"):
                    field_name, csrf_val = extract_csrf_token(
                        pre_resp["body"],
                        csrf_regex=profile.get("csrf_regex"),
                        csrf_field=profile.get("csrf_field"),
                    )
                    if csrf_val:
                        csrf_hdr = profile.get("csrf_header")
                        if csrf_hdr:
                            req_headers[str(csrf_hdr)] = csrf_val
                        target_field = profile.get("csrf_field") or field_name
                        if target_field and target_field not in payload_data:
                            payload_data[target_field] = csrf_val
            except Exception as exc:
                if not quiet:
                    print_warning(f"Pre-login CSRF fetch gagal: {exc}")

        if ptype == "json_login":
            body = json.dumps(payload_data)
            req_headers.setdefault("Content-Type", "application/json")
            req_headers.setdefault("Accept", "application/json")
        else:
            body = urlencode(payload_data)
            req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

        if not quiet:
            print_info(f"Executing {ptype} macro against {full_login}...")
        try:
            resp = session.request(method, full_login, headers=req_headers, body=body, follow_redirects=True, allow_reauth=False)
        except Exception as exc:
            if not quiet:
                print_warning(f"Auth login macro gagal: {exc}")
            return {"authenticated": False, "type": ptype, "detail": str(exc), "tokens": []}

        if resp["status"] >= 400:
            msg = f"Login macro returned HTTP {resp['status']}"
            if not quiet:
                print_warning(msg)
            return {"authenticated": False, "type": ptype, "detail": msg, "tokens": []}

        _apply_extracted_token(session, profile, resp)
        host = urlparse(base_url).hostname or ""
        jar = session.get_cookies(host)
        if jar and "Cookie" in session.default_headers:
            merged = _parse_cookie_pairs(session.default_headers.get("Cookie", ""))
            merged.update(jar)
            session.default_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in merged.items())

        if extra_headers:
            for k, v in extra_headers.items():
                if k.lower() not in ("content-type",):
                    session.default_headers.setdefault(k, v)

    # Optional verification request
    verify_url = profile.get("verify_url")
    verify_indicator = profile.get("verify_indicator")
    if verify_url:
        full_ver = verify_url if verify_url.startswith(("http://", "https://")) else urljoin(base_url, verify_url)
        try:
            vresp = session.request("GET", full_ver, follow_redirects=True, allow_reauth=False)
            if vresp["status"] >= 400 or (verify_indicator and verify_indicator not in vresp.get("body", "")):
                msg = f"Auth verification failed at {full_ver} (HTTP {vresp['status']})"
                if not quiet:
                    print_warning(msg)
                return {"authenticated": False, "type": ptype, "detail": msg, "tokens": []}
        except Exception as exc:
            return {"authenticated": False, "type": ptype, "detail": str(exc), "tokens": []}

    if register_refresh and profile.get("auto_refresh", True):
        if ptype in ("form_login", "json_login") or profile.get("refresh_url"):
            session.reauth_callback = lambda sess: refresh_session_profile(sess, profile, base_url)

    tokens = extract_bearer_or_jwt_tokens(session.default_headers, session.get_cookies())
    if not quiet:
        print_success(f"Auth profile ({ptype}) aktif ({len(session.default_headers)} header, {len(tokens)} JWT terdeteksi).")
    return {"authenticated": True, "type": ptype, "detail": f"Authenticated via {ptype}", "tokens": tokens}
