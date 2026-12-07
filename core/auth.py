"""
Declarative Authentication Profile & Session Macro Engine (Pure Standard Library).

Supports:
- `headers` / `bearer` / `basic` static authentication profiles
- `form_login` (application/x-www-form-urlencoded) & `json_login` (application/json)
  automated login flows extracting session cookies (into PersistentSession's Cookie Jar)
  and/or JSON access tokens via dotted path (`token_json_path`, e.g. `data.access_token`)
- Optional `verify_url` + `verify_indicator` health check to confirm authentication succeeded
- Dual-context usage (primary vs secondary/unauthenticated) for Access-Control differential audits
"""

import os
import json
import base64
from urllib.parse import urljoin, urlencode

from core.http_client import PersistentSession
from core.ui import print_info, print_success, print_warning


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


def authenticate_session(session: PersistentSession, profile: dict, base_url: str) -> dict:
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
        payload_data = profile.get("payload") or profile.get("credentials") or {}
        req_headers = dict(extra_headers)

        if ptype == "json_login":
            body = json.dumps(payload_data)
            req_headers.setdefault("Content-Type", "application/json")
            req_headers.setdefault("Accept", "application/json")
        else:
            body = urlencode(payload_data)
            req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

        print_info(f"Executing {ptype} macro against {full_login}...")
        try:
            resp = session.request(method, full_login, headers=req_headers, body=body, follow_redirects=True)
        except Exception as exc:
            print_warning(f"Auth login macro gagal: {exc}")
            return {"authenticated": False, "type": ptype, "detail": str(exc), "tokens": []}

        if resp["status"] >= 400:
            msg = f"Login macro returned HTTP {resp['status']}"
            print_warning(msg)
            return {"authenticated": False, "type": ptype, "detail": msg, "tokens": []}

        # Extract token from JSON response if configured
        tok_path = profile.get("token_json_path")
        if tok_path and resp.get("body"):
            try:
                parsed_body = json.loads(resp["body"])
                extracted_tok = _extract_json_path(parsed_body, tok_path)
                if extracted_tok:
                    prefix = str(profile.get("token_prefix", "Bearer")).strip()
                    hdr_name = str(profile.get("token_header", "Authorization")).strip()
                    session.default_headers[hdr_name] = f"{prefix} {extracted_tok}".strip() if prefix else str(extracted_tok)
            except Exception as exc:
                print_warning(f"Gagal mengekstrak token dari '{tok_path}': {exc}")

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
            vresp = session.request("GET", full_ver, follow_redirects=True)
            if vresp["status"] >= 400 or (verify_indicator and verify_indicator not in vresp.get("body", "")):
                msg = f"Auth verification failed at {full_ver} (HTTP {vresp['status']})"
                print_warning(msg)
                return {"authenticated": False, "type": ptype, "detail": msg, "tokens": []}
        except Exception as exc:
            return {"authenticated": False, "type": ptype, "detail": str(exc), "tokens": []}

    tokens = extract_bearer_or_jwt_tokens(session.default_headers, session.get_cookies())
    print_success(f"Auth profile ({ptype}) aktif ({len(session.default_headers)} header, {len(tokens)} JWT terdeteksi).")
    return {"authenticated": True, "type": ptype, "detail": f"Authenticated via {ptype}", "tokens": tokens}
