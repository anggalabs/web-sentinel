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


_VAR_TEMPLATE_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}")


def _interpolate_vars(value, variables: dict):
    """Recursively substitute {{var}} placeholders across strings, dicts, and lists."""
    if not variables:
        return value
    if isinstance(value, str):
        return _VAR_TEMPLATE_RE.sub(lambda m: str(variables.get(m.group(1), m.group(0))), value)
    if isinstance(value, dict):
        return {k: _interpolate_vars(v, variables) for k, v in value.items()}
    if isinstance(value, list):
        return [_interpolate_vars(item, variables) for item in value]
    return value


def _extract_step_variables(session: PersistentSession, base_url: str, resp: dict, rules: list, variables: dict):
    """Extract variables from a multi-step response (csrf, json, regex, header, cookie)."""
    if isinstance(rules, dict):
        rules = [rules]
    host = urlparse(base_url).hostname or ""
    body = resp.get("body", "") or ""
    headers = resp.get("headers") or {}
    for rule in rules or []:
        if not isinstance(rule, dict):
            continue
        target_var = str(rule.get("as") or rule.get("name") or "").strip()
        source = str(rule.get("from") or "json").lower().strip()
        if not target_var:
            continue
        val = None
        if source == "csrf":
            _, val = extract_csrf_token(body, csrf_regex=rule.get("regex"), csrf_field=rule.get("field"))
        elif source == "json":
            try:
                parsed = json.loads(body)
                val = _extract_json_path(parsed, str(rule.get("path") or ""))
            except Exception:
                val = None
        elif source == "regex":
            pat = rule.get("pattern") or rule.get("regex") or ""
            if pat:
                try:
                    m = re.search(pat, body, re.I | re.S)
                    if m:
                        val = m.group(1) if m.lastindex else m.group(0)
                except re.error:
                    val = None
        elif source == "header":
            want = str(rule.get("header") or rule.get("field") or "").lower()
            for hk, hv in headers.items():
                if str(hk).lower() == want:
                    val = hv
                    break
        elif source == "cookie":
            ck_name = str(rule.get("cookie") or rule.get("field") or "").strip()
            jar = session.get_cookies(host)
            if ck_name and ck_name in jar:
                val = jar[ck_name]
        if val is not None and str(val) != "":
            variables[target_var] = str(val)


def _execute_multi_step_macro(
    session: PersistentSession,
    profile: dict,
    base_url: str,
    extra_headers: dict,
    quiet: bool = False,
) -> tuple:
    """Execute sequential multi-step auth macro with variable extraction & interpolation.

    Returns (ok: bool, detail: str, last_resp: dict).
    """
    steps = profile.get("steps") or []
    if not isinstance(steps, list) or not steps:
        return False, "Missing non-empty 'steps' list in multi_step auth profile", {}

    variables = {str(k): str(v) for k, v in (profile.get("vars") or {}).items()}
    if not quiet:
        print_info(f"Executing multi_step auth macro ({len(steps)} step(s))...")

    last_resp = {}
    for idx, raw_step in enumerate(steps[:12], 1):
        if not isinstance(raw_step, dict):
            continue
        raw_url = str(raw_step.get("url") or "").strip()
        if not raw_url:
            return False, f"Multi-step auth step #{idx} missing 'url'", last_resp
        step_url = _interpolate_vars(raw_url, variables)
        full_url = step_url if step_url.startswith(("http://", "https://")) else urljoin(base_url, step_url)
        method = str(raw_step.get("method", "GET")).upper()
        req_headers = _interpolate_vars(dict(extra_headers or {}), variables)
        if isinstance(raw_step.get("headers"), dict):
            req_headers.update(_interpolate_vars(raw_step["headers"], variables))

        body = None
        raw_body = raw_step.get("body")
        if raw_body is not None and not isinstance(raw_body, dict):
            body = _interpolate_vars(str(raw_body), variables)
        elif isinstance(raw_body, dict) or raw_step.get("payload") is not None or raw_step.get("credentials") is not None:
            raw_dict = raw_body if isinstance(raw_body, dict) else (raw_step.get("payload") or raw_step.get("credentials") or {})
            payload_data = _interpolate_vars(dict(raw_dict), variables)
            ctype = str(raw_step.get("content_type") or ("json" if raw_step.get("json") else "form")).lower()
            if "json" in ctype:
                body = json.dumps(payload_data)
                req_headers.setdefault("Content-Type", "application/json")
                req_headers.setdefault("Accept", "application/json")
            else:
                body = urlencode(payload_data)
                req_headers.setdefault("Content-Type", "application/x-www-form-urlencoded")

        follow_redirects = bool(raw_step.get("follow_redirects", True))
        try:
            resp = session.request(
                method, full_url, headers=req_headers, body=body,
                follow_redirects=follow_redirects, allow_reauth=False,
            )
        except Exception as exc:
            if not quiet:
                print_warning(f"Multi-step auth step #{idx} gagal: {exc}")
            return False, f"Step #{idx} failed: {exc}", last_resp

        last_resp = resp
        expect_status = raw_step.get("expect_status")
        if expect_status is not None:
            allowed = expect_status if isinstance(expect_status, list) else [expect_status]
            if resp["status"] not in allowed:
                msg = f"Multi-step auth step #{idx} returned HTTP {resp['status']} (expected {allowed})"
                if not quiet:
                    print_warning(msg)
                return False, msg, resp
        elif resp["status"] >= 400 and not raw_step.get("allow_error"):
            msg = f"Multi-step auth step #{idx} returned HTTP {resp['status']}"
            if not quiet:
                print_warning(msg)
            return False, msg, resp

        _extract_step_variables(session, base_url, resp, raw_step.get("extract") or [], variables)
        if raw_step.get("token_json_path"):
            _apply_extracted_token(session, raw_step, resp)
        if isinstance(raw_step.get("set_header"), dict):
            for hk, hv in _interpolate_vars(raw_step["set_header"], variables).items():
                session.default_headers[str(hk)] = str(hv)
        if isinstance(raw_step.get("set_headers"), dict):
            for hk, hv in _interpolate_vars(raw_step["set_headers"], variables).items():
                session.default_headers[str(hk)] = str(hv)

    if last_resp and profile.get("token_json_path"):
        _apply_extracted_token(session, profile, last_resp)
    if isinstance(profile.get("set_header"), dict):
        for hk, hv in _interpolate_vars(profile["set_header"], variables).items():
            session.default_headers[str(hk)] = str(hv)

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

    return True, f"Authenticated via multi_step ({len(steps)} step(s))", last_resp


def is_refreshable_profile(profile: dict) -> bool:
    """True when an expired session can be refreshed without operator input
    (``refresh_url`` or a re-runnable login macro).  Static header/bearer/
    basic profiles cannot be refreshed."""
    if not profile:
        return False
    if str(profile.get("refresh_url") or "").strip():
        return True
    ptype = str(profile.get("type") or ("multi_step" if profile.get("steps") else "headers")).lower().strip()
    return ptype in ("form_login", "json_login", "multi_step", "macro")


def profile_seed_urls(profile: dict, base_url: str) -> list:
    """Post-login landing URLs declared by a profile, as absolute URLs.

    Reads ``seed_urls`` / ``start_url`` / ``home_url`` / ``dashboard_url`` /
    ``verify_url`` (in that order, deduped).  Login URLs are never seeds.
    """
    if not profile:
        return []
    raw = []
    for key in ("seed_urls", "start_urls"):
        val = profile.get(key)
        if isinstance(val, (list, tuple)):
            raw.extend(str(v) for v in val)
        elif val:
            raw.append(str(val))
    for key in ("start_url", "home_url", "dashboard_url", "verify_url"):
        if profile.get(key):
            raw.append(str(profile[key]))
    seeds = []
    for item in raw:
        item = item.strip()
        if not item:
            continue
        full = item if item.startswith(("http://", "https://")) else urljoin(base_url, item)
        if full not in seeds:
            seeds.append(full)
    return seeds[:12]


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

    ptype = str(profile.get("type") or ("multi_step" if profile.get("steps") else "headers")).lower().strip()
    if ptype in ("form_login", "json_login", "multi_step", "macro"):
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
    """Apply an auth profile (static headers/basic/bearer or single/multi-step login macro) to `session`.

    Returns dict: {"authenticated": bool, "type": str, "detail": str, "tokens": list}
    """
    if not profile:
        return {"authenticated": False, "type": "none", "detail": "No auth profile configured", "tokens": []}

    ptype = str(profile.get("type") or ("multi_step" if profile.get("steps") else "headers")).lower().strip()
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

    elif ptype in ("multi_step", "macro"):
        ok, detail, _ = _execute_multi_step_macro(session, profile, base_url, extra_headers, quiet=quiet)
        if not ok:
            return {"authenticated": False, "type": ptype, "detail": detail, "tokens": []}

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
            req_path = (urlparse(full_ver).path or "").lower()
            final_path = (urlparse(vresp.get("url") or full_ver).path or "").lower()
            redirected_to_login = (
                final_path != req_path
                and not any(tok in req_path for tok in ("login", "signin", "sign-in", "sign_in"))
                and any(tok in final_path for tok in ("login", "signin", "sign-in", "sign_in"))
            )
            if redirected_to_login or vresp["status"] >= 400 or (verify_indicator and verify_indicator not in vresp.get("body", "")):
                reason = f"redirected to {final_path}" if redirected_to_login else f"HTTP {vresp['status']}"
                msg = f"Auth verification failed at {full_ver} ({reason})"
                if not quiet:
                    print_warning(msg)
                return {"authenticated": False, "type": ptype, "detail": msg, "tokens": []}
        except Exception as exc:
            return {"authenticated": False, "type": ptype, "detail": str(exc), "tokens": []}

    if register_refresh and profile.get("auto_refresh", True):
        if ptype in ("form_login", "json_login", "multi_step", "macro") or profile.get("refresh_url"):
            session.reauth_callback = lambda sess: refresh_session_profile(sess, profile, base_url)

    tokens = extract_bearer_or_jwt_tokens(session.default_headers, session.get_cookies())
    if not quiet:
        print_success(f"Auth profile ({ptype}) aktif ({len(session.default_headers)} header, {len(tokens)} JWT terdeteksi).")
    return {"authenticated": True, "type": ptype, "detail": f"Authenticated via {ptype}", "tokens": tokens}
