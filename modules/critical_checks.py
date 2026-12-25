"""
Critical-surface checks (race / cache / reset / OAuth / GraphQL / WebSocket /
JWT weak secret / second-order injection).

Pure Python standard library, Python >= 3.8.  This module is deliberately
*not* wired into the pipeline yet: the coordinator decides where
``run_critical_checks`` runs (Critical Hunt / Module 9 / Module 12) and how
its findings are aggregated.  Every checker is also callable on its own.

Safety contract (strictly authorized, non-destructive auditing only):

* Candidates come from data the crawler / OpenAPI / traffic import already
  discovered, or from a small bounded set of well-known read-only paths
  (password-reset pages, GraphQL endpoints).  No new crawling, no endpoint
  guessing beyond those caps, and HTTP probes stay on the target host
  (explicit OAuth authorization URLs and related-host WebSockets excepted).
* Race probes burst only a caller-declared single-use / benign-marker
  operation that carries a verify URL and a revert spec (or is an explicit
  benign marker endpoint).  Pattern-only candidates are reported
  ``tentative`` and are never sent a state-changing request.
* Cache probes use a unique, unguessable cache-buster per attempt, so the
  only cache entry that can be poisoned is the probe's own URL variant;
  shared cache entries are never touched.  Cookie jars are disabled on the
  probe sessions so persistence cannot be explained by a Set-Cookie.
* Password-reset checks only GET the reset page/form and inspect how the
  reset link is constructed.  No reset is ever submitted, for any account.
* OAuth checks only GET the authorization endpoint with mutated parameters
  and never follow a redirect to an attacker host, never log in, and never
  redeem a code/token.
* GraphQL checks introspect and differentially replay read-only queries.
  The only mutation ever executed is an allowlisted benign marker mutation
  (``ping``/``echo``/``noop``/...); sensitive mutations named by the schema
  are reported, never executed.
* WebSocket checks perform RFC 6455 handshakes with/without auth and with a
  foreign Origin, then send only a protocol ping frame and a benign
  ``{"type": "ping", "marker": ...}`` text frame.  No channel subscription
  or data request is ever sent.
* JWT weak-secret verification is fully offline (local HMAC comparison
  against a small built-in wordlist).  The recovered secret is masked in
  every finding; it never appears in evidence or PoC output.
* Second-order probes store one inert unique marker (plus a safe SSTI
  arithmetic expression in the style of ``modules.dast_scanner``) through an
  already-discovered vector and observe already-discovered pages.  No data
  access payload is used.

Confidence is honest: ``confirmed`` requires a differential proof that is
safe to obtain (cached marker served to a clean request, state counter
incremented more than once, attacker redirect actually issued, HMAC match,
template arithmetic evaluated on another page, ...).  Anything that would
need a login as someone else, a real reset email, a destructive mutation,
or a shared-cache write stays ``firm``/``tentative`` and says why.

Finding shape mirrors the existing DAST / auth-audit dicts so the reporter
can aggregate it unchanged::

    {"vulnerable": True, "name": ..., "type": ..., "title": ...,
     "severity": "CRITICAL|HIGH|MEDIUM|LOW", "confidence":
     "confirmed|firm|tentative", "url": ..., "location": <path>,
     "method": ..., "param": ..., "evidence": ..., "detail": <evidence>,
     "evidence_snippet": ..., "cwe": ..., "poc_curl": <redacted curl>,
     "check": <checker id>, "module": "Critical Checks",
     "remediation": ...}

``poc_curl`` is built with ``core.http_client.build_curl_reproducer``,
which redacts Authorization/Cookie/X-Api-Key headers.  Sensitive query
parameters (token/code/password/secret/...) are redacted from URLs too.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import socket
import ssl
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlparse, urlunparse

from core.auth import extract_bearer_or_jwt_tokens
from core.concurrency import ScanCancelled
from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, build_curl_reproducer, managed_session, normalize_url
from core.ui import print_danger, print_info, print_success, print_warning

# Checker ids, in runner order.
CHECKS = (
    "race_condition",
    "cache_poisoning",
    "password_reset_poisoning",
    "oauth_flow",
    "graphql_mutation_authz",
    "websocket_authz",
    "jwt_weak_secret",
    "second_order_injection",
)

# Hard per-checker candidate caps.  A caller-supplied budget can only lower
# these, never raise them, so request volume stays bounded by construction.
HARD_CAPS = {
    "race_condition": 3,        # candidates; burst of RACE_BURST each
    "cache_poisoning": 3,       # URLs; <=3 headers x (baseline+probe+verify)
    "password_reset_poisoning": 4,  # pages; baseline + <=2 header probes
    "oauth_flow": 2,            # authorization URLs; <=4 GETs each
    "graphql_mutation_authz": 2,    # endpoints; <=4 POSTs each
    "websocket_authz": 4,       # endpoints; <=3 handshakes each
    "jwt_weak_secret": 10,      # tokens; offline HMAC only
    "second_order_injection": 3,    # vectors; <=2 observation pages
}
RACE_BURST = 5
MAX_OBSERVATION_URLS = 2

_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_CONF_RANK = {"confirmed": 0, "firm": 1, "tentative": 2}
_SENSITIVE_QUERY_KEYS = frozenset((
    "token", "access_token", "refresh_token", "id_token", "code", "password",
    "passwd", "secret", "api_key", "apikey", "key", "auth", "session",
    "reset_token", "otp", "signature", "sig", "state", "nonce",
    "code_challenge", "code_verifier",
))
_AUTH_HEADER_KEYS = frozenset(("authorization", "cookie", "x-api-key", "x-auth-token"))


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

def _cap(check, budget):
    """Effective candidate cap: caller budget clamped to the hard cap."""
    hard = HARD_CAPS[check]
    if budget is None:
        return hard
    try:
        return max(0, min(int(budget), hard))
    except (TypeError, ValueError):
        return hard


def _check_cancelled(cancel_event):
    if cancel_event is not None and cancel_event.is_set():
        raise ScanCancelled("Scan dibatalkan oleh pengguna.")


def _marker(prefix):
    """Unique inert marker token for one probe (never token-shaped)."""
    return prefix + uuid.uuid4().hex[:12]


def _marker_host(kind):
    """Unique reserved-domain host marker, e.g. ws-cache-<hex>.example."""
    return "ws-%s-%s.example" % (kind, uuid.uuid4().hex[:10])


def _redact_url(url):
    """Redact sensitive query/fragment parameter values from a URL string."""
    try:
        parsed = urlparse(str(url or ""))
    except Exception:
        return str(url or "")

    def _clean(qs):
        pairs = []
        for key, val in parse_qsl(qs, keep_blank_values=True):
            if key.lower() in _SENSITIVE_QUERY_KEYS:
                val = "<REDACTED>"
            pairs.append((key, val))
        return urlencode(pairs)

    return urlunparse((
        parsed.scheme, parsed.netloc, parsed.path, parsed.params,
        _clean(parsed.query), _clean(parsed.fragment) if "=" in parsed.fragment else parsed.fragment,
    ))


# Parameters redacted in reports but preserved on the wire: an OAuth
# authorization request without its state/PKCE challenge is a different
# (invalid) flow, so stripping them would break the differential.
_WIRE_PRESERVED_KEYS = frozenset(("state", "nonce", "code_challenge"))


def _strip_sensitive_query(url):
    """Drop sensitive query parameters entirely (never replay them)."""
    parsed = urlparse(str(url or ""))
    pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
             if k.lower() in _WIRE_PRESERVED_KEYS
             or (k.lower() not in _SENSITIVE_QUERY_KEYS and k.lower() != "email")]
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                       urlencode(pairs), ""))


def _finding(check, name, severity, confidence, url, method, param, evidence,
             cwe, remediation, poc_headers=None, poc_body=None, poc_url=None):
    """Build one finding dict in the existing DAST/auth-audit shape."""
    safe_url = _redact_url(url)
    path = urlparse(safe_url).path or safe_url
    poc = build_curl_reproducer(method, _redact_url(poc_url or url),
                                headers=poc_headers, body=poc_body)
    snippet = " ".join(str(evidence).split())
    if len(snippet) > 180:
        snippet = snippet[:177] + "..."
    return {
        "vulnerable": True,
        "name": name,
        "type": name,
        "title": name,
        "severity": severity,
        "confidence": confidence,
        "url": safe_url,
        "location": path,
        "method": method,
        "param": param,
        "evidence": evidence,
        "detail": evidence,
        "evidence_snippet": snippet,
        "cwe": cwe,
        "poc_curl": poc,
        "check": check,
        "module": "Critical Checks",
        "remediation": remediation,
    }


def _urls_from(items):
    """Normalize str/dict candidate items into a deduped URL list."""
    out = []
    seen = set()
    for item in items or []:
        if isinstance(item, dict):
            url = item.get("url") or item.get("href") or item.get("endpoint") or ""
        else:
            url = str(item or "")
        url = url.strip()
        if url and url not in seen:
            seen.add(url)
            out.append(url)
    return out


def _same_netloc(target_url, url):
    t = urlparse(target_url)
    u = urlparse(str(url or ""))
    return bool(u.netloc) and u.netloc.lower() == t.netloc.lower()


def _related_host(target_url, url):
    """True for same host or a subdomain relationship (WebSocket/GraphQL)."""
    t = (urlparse(target_url).hostname or "").lower()
    u = (urlparse(str(url or "")).hostname or "").lower()
    if not t or not u:
        return False
    return u == t or u.endswith("." + t) or t.endswith("." + u)


def _request(session, method, url, headers=None, body=None, cancel_event=None):
    """One bounded request; returns the response dict or None on error."""
    _check_cancelled(cancel_event)
    try:
        return session.request(method, url, headers=headers, body=body,
                               follow_redirects=False, allow_reauth=False)
    except ScanCancelled:
        raise
    except Exception:
        return None


def _clone_session(session, authenticated=True, strip_cookie=False, cancel_event=None):
    """Fresh session sharing timeout/proxy/telemetry, without the cookie jar.

    ``authenticated=False`` drops every credential header, giving a clean
    unauthenticated differential.  ``strip_cookie=True`` keeps bearer/API-key
    auth but drops Cookie so a Set-Cookie cannot fake persistence.
    """
    headers = {}
    for key, val in (getattr(session, "default_headers", None) or {}).items():
        lk = str(key).lower()
        if not authenticated and lk in _AUTH_HEADER_KEYS:
            continue
        if strip_cookie and lk == "cookie":
            continue
        headers[key] = val
    return PersistentSession(
        timeout=getattr(session, "timeout", DEFAULT_TIMEOUT),
        proxy_url=getattr(session, "proxy_url", None),
        default_headers=headers,
        delay=getattr(session, "delay", 0.0),
        use_cookie_jar=False,
        cancel_event=cancel_event if cancel_event is not None else getattr(session, "cancel_event", None),
        telemetry=getattr(session, "telemetry", None),
    )


def _body(resp):
    return (resp or {}).get("body", "") or ""


def _status(resp):
    return (resp or {}).get("status", 0) or 0


def _header(resp, name):
    return ((resp or {}).get("headers_lower") or {}).get(name.lower(), "") or ""


def _send_spec(session, spec, cancel_event=None):
    """Send one caller-declared request spec {method,url,json|form|body,headers}."""
    method = str(spec.get("method") or "POST").upper()
    url = spec.get("url") or ""
    headers = dict(spec.get("headers") or {})
    body = spec.get("body")
    if isinstance(spec.get("json"), dict):
        body = json.dumps(spec["json"])
        headers.setdefault("Content-Type", "application/json")
        headers.setdefault("Accept", "application/json")
    elif isinstance(spec.get("form"), dict):
        body = urlencode(spec["form"])
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    return _request(session, method, url, headers=headers or None, body=body,
                    cancel_event=cancel_event)


def _spec_poc_body(spec):
    """PoC body for a spec with sibling values replaced by placeholders."""
    if isinstance(spec.get("json"), dict):
        redacted = {k: (v if isinstance(v, (int, float, bool)) or
                        str(k).lower() in ("code", "coupon", "marker", "type")
                        else "<value>")
                    for k, v in spec["json"].items()}
        return json.dumps(redacted)
    if isinstance(spec.get("form"), dict):
        return urlencode({k: "<value>" for k in spec["form"]})
    return None


def _send_vector(session, vector, payload, cancel_event=None):
    """Send one DAST-shaped vector {method,url,param,sibling_fields,content_type}.

    Mirrors ``modules.dast_scanner._send_vector`` (kept local so this module
    stays importable without the DAST scanner).  Returns (resp, poc_url,
    poc_body).
    """
    method = str(vector.get("method") or "GET").upper()
    param = str(vector.get("param") or "")
    base_url = vector.get("url") or ""
    content_type = vector.get("content_type", "form")

    if content_type == "path":
        tpl = vector.get("url_template") or ""
        encoded = quote(str(payload), safe="")
        if tpl and ("{%s}" % param) in tpl:
            target = tpl.replace("{%s}" % param, encoded)
        else:
            parsed = urlparse(base_url)
            parts = parsed.path.rstrip("/").split("/")
            if len(parts) > 1:
                parts[-1] = encoded
            target = urlunparse((parsed.scheme, parsed.netloc, "/".join(parts) or "/",
                                 parsed.params, parsed.query, ""))
        return _request(session, method, target, cancel_event=cancel_event), target, None

    if content_type == "json" and method in ("POST", "PUT", "PATCH"):
        data = dict(vector.get("sibling_fields") or {})
        data[param] = payload
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        resp = _request(session, method, base_url, headers=headers,
                        body=json.dumps(data), cancel_event=cancel_event)
        poc_data = {k: (payload if k == param else "<value>") for k in data}
        return resp, base_url, json.dumps(poc_data)

    if method == "POST":
        data = dict(vector.get("sibling_fields") or {})
        data[param] = payload
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        resp = _request(session, "POST", base_url, headers=headers,
                        body=urlencode(data), cancel_event=cancel_event)
        poc_data = {k: (payload if k == param else "<value>") for k in data}
        return resp, base_url, urlencode(poc_data)

    parsed = urlparse(base_url)
    pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True) if k != param]
    pairs.append((param, payload))
    target = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                         urlencode(pairs), ""))
    return _request(session, "GET", target, cancel_event=cancel_event), target, None


# --------------------------------------------------------------------------
# 1. Race condition (single-use / benign-marker operations only)
# --------------------------------------------------------------------------

_RACE_PATH_HINTS = (
    "coupon", "redeem", "voucher", "promo", "claim", "gift", "reward",
    "vote", "like", "follow", "withdraw", "transfer", "checkout", "order",
    "balance", "credit", "once", "ws-race",
)
_RACE_REJECT_RE = re.compile(
    r"(already|redeemed|claimed|used|conflict|duplicate|limit|exceeded|insufficient)",
    re.I,
)
_COUNT_KEYS = ("count", "uses", "used", "redemptions", "claimed", "quantity", "total")


def _race_count(session, candidate, cancel_event=None):
    """Read the state counter from the candidate's verify URL, or None."""
    verify_url = candidate.get("verify_url") or ""
    if not verify_url:
        return None
    resp = _request(session, "GET", verify_url, cancel_event=cancel_event)
    if resp is None or _status(resp) != 200:
        return None
    text = _body(resp)
    try:
        obj = json.loads(text)
    except Exception:
        obj = None
    field = candidate.get("count_field") or ""
    if field and isinstance(obj, dict):
        node = obj
        for part in field.split("."):
            if not isinstance(node, dict) or part not in node:
                node = None
                break
            node = node[part]
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            return int(node)
        return None
    if isinstance(obj, dict):
        for key in _COUNT_KEYS:
            val = obj.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                return int(val)
    match = re.search(r'"(?:%s)"\s*:\s*(\d+)' % "|".join(_COUNT_KEYS), text)
    return int(match.group(1)) if match else None


def _race_candidates(candidates, vectors):
    """Normalize explicit candidates plus race-hinted DAST vectors."""
    items = []
    for cand in candidates or []:
        if isinstance(cand, dict) and cand.get("url"):
            items.append(dict(cand))
        elif isinstance(cand, str) and cand.strip():
            items.append({"url": cand.strip(), "method": "POST"})
    for vec in vectors or []:
        if not isinstance(vec, dict) or not vec.get("url"):
            continue
        path = (urlparse(vec["url"]).path or "").lower()
        if any(hint in path for hint in _RACE_PATH_HINTS):
            item = {"url": vec["url"], "method": vec.get("method") or "POST",
                    "param": vec.get("param") or ""}
            if vec.get("content_type") == "json":
                item["json"] = dict(vec.get("sibling_fields") or {})
            items.append(item)
    deduped = []
    seen = set()
    for item in items:
        key = (str(item.get("method") or "POST").upper(), item.get("url"))
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def check_race_condition(session, target_url, candidates=None, vectors=None,
                         budget=None, cancel_event=None):
    """Bounded race-condition check on single-use / benign-marker endpoints.

    A candidate is burst-probed (``RACE_BURST`` concurrent identical
    requests) only when the caller declares it ``single_use``/``benign``
    *and* supplies ``verify_url`` + ``revert`` (a request spec that undoes
    one application), or marks it ``benign_marker`` (an endpoint whose only
    effect is recording an inert marker).  ``confirmed`` additionally
    requires the verify counter to move by more than one (or distinct
    incrementing counters in the burst responses).  Everything else that
    merely looks race-prone is ``tentative`` and receives no
    state-changing request at all.
    """
    findings = []
    items = _race_candidates(candidates, vectors)[:_cap("race_condition", budget)]
    for cand in items:
        _check_cancelled(cancel_event)
        url = cand.get("url") or ""
        method = str(cand.get("method") or "POST").upper()
        if not _same_netloc(target_url, url) or method not in ("POST", "PUT", "PATCH"):
            continue
        path = (urlparse(url).path or "").lower()
        hinted = any(hint in path for hint in _RACE_PATH_HINTS)
        declared = bool(cand.get("single_use") or cand.get("benign") or cand.get("benign_marker"))
        if not hinted and not declared:
            continue
        verify_url = cand.get("verify_url") or ""
        revert = cand.get("revert") if isinstance(cand.get("revert"), dict) else None
        reversible = bool(verify_url and revert and _same_netloc(target_url, verify_url)
                          and _same_netloc(target_url, revert.get("url") or ""))
        safe_probe = declared and (reversible or bool(cand.get("benign_marker")))

        if not safe_probe:
            findings.append(_finding(
                "race_condition",
                "Potential Race Condition Surface (Single-Use Operation Not Safely Probable)",
                "MEDIUM", "tentative", url, method, cand.get("param") or "concurrency",
                "Endpoint path suggests a single-use/state-changing operation, but no "
                "caller-declared benign marker, verify URL, and revert spec were "
                "supplied, so no concurrent probe was sent and atomicity is unproven. "
                "Re-test manually with a disposable test account/coupon.",
                "CWE-362",
                "Enforce atomic check-and-apply (unique constraint, row lock, or "
                "idempotency key) on single-use operations.",
                poc_body=_spec_poc_body(cand),
            ))
            continue

        before = _race_count(session, cand, cancel_event=cancel_event) if verify_url else None

        def _burst_one(_idx):
            return _send_spec(session, cand, cancel_event=cancel_event)

        responses = []
        with ThreadPoolExecutor(max_workers=RACE_BURST) as pool:
            for resp in pool.map(_burst_one, range(RACE_BURST)):
                responses.append(resp)
        successes = [r for r in responses
                     if r is not None and 200 <= _status(r) < 300
                     and not _RACE_REJECT_RE.search(_body(r)[:4096])]
        after = _race_count(session, cand, cancel_event=cancel_event) if verify_url else None
        delta = (after - before) if (before is not None and after is not None) else None

        # Distinct incrementing counters inside burst responses are also
        # state proof for benign-marker endpoints without a verify URL.
        counters = []
        for resp in successes:
            match = re.search(r'"(?:%s)"\s*:\s*(\d+)' % "|".join(_COUNT_KEYS), _body(resp))
            if match:
                counters.append(int(match.group(1)))
        counter_span = (max(counters) - min(counters)) if len(counters) >= 2 else 0

        if len(successes) <= 1 and (delta is None or delta <= 1):
            continue  # atomicity held under the bounded burst

        proven = (delta is not None and delta > 1) or counter_span >= 1
        cleanup_note = ""
        if proven and revert and delta is not None and delta > 1:
            # Undo the extra applications so the probe leaves the account
            # as it found it (best effort, bounded).
            undone = 0
            for _ in range(min(delta - 1, RACE_BURST)):
                resp = _send_spec(session, revert, cancel_event=cancel_event)
                if resp is not None and 200 <= _status(resp) < 300:
                    undone += 1
            cleanup_note = (" Cleanup: %d/%d extra application(s) reverted via the "
                            "caller-supplied revert spec." % (undone, delta - 1))

        if proven:
            findings.append(_finding(
                "race_condition",
                "Race Condition in Single-Use Operation (Concurrent Requests All Applied)",
                "HIGH", "confirmed", url, method, cand.get("param") or "concurrency",
                "%d concurrent identical requests were accepted and the state counter "
                "moved by %s (before=%s, after=%s), so the single-use check is not "
                "atomic.%s" % (len(successes),
                               delta if delta is not None else "more than one step",
                               before, after, cleanup_note),
                "CWE-362",
                "Make check-and-apply atomic (unique constraint, SELECT ... FOR "
                "UPDATE, or idempotency keys) and re-test with concurrent requests.",
                poc_body=_spec_poc_body(cand),
            ))
        else:
            findings.append(_finding(
                "race_condition",
                "Race Condition Suspected (Multiple Concurrent Requests Accepted)",
                "MEDIUM", "tentative", url, method, cand.get("param") or "concurrency",
                "%d of %d concurrent identical requests returned success, but no "
                "verify counter proved the state was applied more than once, so "
                "this is not confirmed; the operation may legitimately allow "
                "repetition." % (len(successes), RACE_BURST),
                "CWE-362",
                "Verify with a disposable single-use resource whether concurrent "
                "requests apply more than once; enforce atomicity/idempotency.",
                poc_body=_spec_poc_body(cand),
            ))
    return findings


# --------------------------------------------------------------------------
# 2. Cache poisoning (unique cache-buster; own entry only)
# --------------------------------------------------------------------------

_CACHE_UNKEYED_HEADERS = ("X-Forwarded-Host", "X-Host", "X-Original-Host")
_CACHE_SENSITIVE_PATH = ("account", "profile", "admin", "reset", "login", "logout",
                         "settings", "billing", "private")


def _marker_in_url_context(resp, marker):
    """True when the marker host appears inside a URL, not plain echo text."""
    location = _header(resp, "location") + " " + _header(resp, "refresh")
    if marker in location:
        return True
    body = _body(resp)[:131072]
    if marker not in body:
        return False
    pattern = re.compile(
        r"(?:https?://|//|href\s*=\s*[\"']|src\s*=\s*[\"']|action\s*=\s*[\"']|"
        r"content\s*=\s*[\"'][^\"']*url=)[^\"'\s<>]*" + re.escape(marker),
        re.I,
    )
    return bool(pattern.search(body))


def _with_cache_buster(url, buster):
    parsed = urlparse(url)
    pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
             if k != "ws_cb"]
    pairs.append(("ws_cb", buster))
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                       urlencode(pairs), ""))


def check_cache_poisoning(session, target_url, urls=None, budget=None,
                          cancel_event=None):
    """Web-cache poisoning via unkeyed headers, isolated by cache-buster.

    For each URL and unkeyed header candidate: a baseline request (its own
    buster), a probe request carrying a unique marker host in the header
    under a fresh unique ``ws_cb`` cache-buster, then a clean verification
    request for the *same* buster URL without the header, from a fresh
    cookie-less session.  Because the buster is unguessable, the only cache
    entry that can hold the marker is the probe's own; no shared entry is
    ever poisoned.  ``confirmed`` requires the clean request to be served
    the marker.  Reflection without persistence is reported only as
    tentative unkeyed-input detection, and not at all when the response
    correctly varies on the header or merely echoes it as plain text.
    """
    findings = []
    candidates = _urls_from(urls) or [target_url]
    candidates = [u for u in candidates if _same_netloc(target_url, u)]
    for url in candidates[:_cap("cache_poisoning", budget)]:
        _check_cancelled(cancel_event)
        path = (urlparse(url).path or "").lower()
        if any(hint in path for hint in _CACHE_SENSITIVE_PATH):
            continue
        clean_url = _strip_sensitive_query(url)
        for header_name in _CACHE_UNKEYED_HEADERS:
            _check_cancelled(cancel_event)
            marker = _marker_host("cache")
            probe_url = _with_cache_buster(clean_url, _marker("wsb"))
            baseline_url = _with_cache_buster(clean_url, _marker("wsb"))

            probe_sess = _clone_session(session, strip_cookie=True, cancel_event=cancel_event)
            try:
                baseline = _request(probe_sess, "GET", baseline_url, cancel_event=cancel_event)
                if baseline is None or _status(baseline) >= 400:
                    break
                probe = _request(probe_sess, "GET", probe_url,
                                 headers={header_name: marker}, cancel_event=cancel_event)
            finally:
                probe_sess.close()
            if probe is None or _status(probe) >= 400:
                continue
            if not _marker_in_url_context(probe, marker):
                continue  # header not reflected into a URL: nothing to poison

            verify_sess = _clone_session(session, strip_cookie=True, cancel_event=cancel_event)
            try:
                verify = _request(verify_sess, "GET", probe_url, cancel_event=cancel_event)
            finally:
                verify_sess.close()
            persisted = verify is not None and _marker_in_url_context(verify, marker)
            vary = _header(probe, "vary").lower()
            cache_control = _header(probe, "cache-control").lower()
            cache_hint = (
                _header(verify, "age") or _header(verify, "x-cache")
                or "public" in cache_control or "max-age" in cache_control
                or "s-maxage" in cache_control
            ) if verify is not None else ""

            if persisted:
                private = "no-store" in cache_control or "private" in cache_control
                findings.append(_finding(
                    "cache_poisoning",
                    "Web Cache Poisoning via Unkeyed %s Header" % header_name,
                    "HIGH", "firm" if private else "confirmed",
                    url, "GET", header_name,
                    "Probe with %s: %s under a unique cache-buster was reflected into "
                    "a URL, and a subsequent clean request for the same buster URL "
                    "(no header, fresh cookie-less session) was still served the "
                    "marker host, proving the poisoned response is cached and the "
                    "header is not part of the cache key%s. Only the probe's own "
                    "unguessable buster URL was used; no shared cache entry was "
                    "poisoned." % (header_name, marker,
                                   " (cache hint: %s)" % str(cache_hint)[:60] if cache_hint else ""),
                    "CWE-444",
                    "Include every header that influences the response in the cache "
                    "key (or Vary), ignore untrusted forwarded-host headers, and use "
                    "a configured canonical host for absolute URLs.",
                    poc_headers={header_name: marker}, poc_url=probe_url,
                ))
            elif header_name.lower() not in vary:
                findings.append(_finding(
                    "cache_poisoning",
                    "Unkeyed %s Header Reflected in URL (Cache Poisoning Not Proven)"
                    % header_name,
                    "MEDIUM", "tentative", url, "GET", header_name,
                    "%s: %s was reflected into a URL in the response, but a clean "
                    "request for the same unique cache-buster URL was not served the "
                    "marker, so caching of the poisoned variant is unproven (the "
                    "response may be uncacheable or keyed correctly). No shared "
                    "cache entry was touched." % (header_name, marker),
                    "CWE-444",
                    "Ignore untrusted forwarded-host headers or include them in the "
                    "cache key/Vary; build absolute URLs from a canonical host.",
                    poc_headers={header_name: marker}, poc_url=probe_url,
                ))
            break  # one header verdict per URL is enough
    return findings


# --------------------------------------------------------------------------
# 3. Password-reset poisoning (GET-only link-construction inspection)
# --------------------------------------------------------------------------

_RESET_PATH_HINTS = ("forgot", "reset", "recover", "password")
_RESET_DEFAULT_PATHS = ("/forgot-password", "/password/reset", "/reset-password",
                        "/auth/forgot-password")


def _reset_marker_context(resp, marker):
    """Describe where the marker host was used to build a reset link, or ''."""
    location = _header(resp, "location")
    if marker in location:
        return "redirect Location header"
    body = _body(resp)[:131072]
    if marker not in body:
        return ""
    patterns = (
        (r"<form\b[^>]*\baction\s*=\s*[\"'][^\"']*" + re.escape(marker), "password-reset form action"),
        (r"<base\b[^>]*\bhref\s*=\s*[\"'][^\"']*" + re.escape(marker), "HTML base href"),
        (r"<link\b[^>]*\bhref\s*=\s*[\"'][^\"']*" + re.escape(marker), "canonical/link href"),
        (r"<a\b[^>]*\bhref\s*=\s*[\"'][^\"']*" + re.escape(marker), "anchor href"),
        (r"<input\b[^>]*\bvalue\s*=\s*[\"'][^\"']*" + re.escape(marker), "hidden form field value"),
        (r"https?://" + re.escape(marker) + r"[^\"'\s<>]*(?:reset|forgot|recover|token)",
         "absolute reset URL in page"),
    )
    for pattern, label in patterns:
        if re.search(pattern, body, re.I):
            return label
    return ""


def check_password_reset_poisoning(session, target_url, urls=None,
                                   candidate_urls=None, budget=None,
                                   cancel_event=None):
    """Password-reset poisoning surface check without requesting any reset.

    Only GET requests are sent: a baseline fetch of the reset page, then
    fetches carrying a unique marker host in ``X-Forwarded-Host`` and (if
    needed) ``Host``.  A finding requires the marker to be used in the
    construction of a form action / base / canonical / reset link, not a
    plain-text echo.  Confidence is capped at ``firm`` because the actual
    reset email is never triggered (for any account), so email-link
    generation itself remains unproven.
    """
    findings = []
    explicit = _urls_from(urls)
    hinted = [u for u in _urls_from(candidate_urls)
              if any(hint in (urlparse(u).path or "").lower() for hint in _RESET_PATH_HINTS)]
    candidates = explicit or hinted
    guessed = False
    if not candidates:
        origin = "%s://%s" % (urlparse(target_url).scheme, urlparse(target_url).netloc)
        candidates = [urljoin(origin + "/", path.lstrip("/")) for path in _RESET_DEFAULT_PATHS]
        guessed = True
    candidates = [u for u in candidates if _same_netloc(target_url, u)]

    for url in candidates[:_cap("password_reset_poisoning", budget)]:
        _check_cancelled(cancel_event)
        clean_url = _strip_sensitive_query(url)
        baseline = _request(session, "GET", clean_url, cancel_event=cancel_event)
        if baseline is None or _status(baseline) in (404, 410):
            continue
        if guessed and _status(baseline) >= 400:
            continue
        for header_name in ("X-Forwarded-Host", "Host"):
            _check_cancelled(cancel_event)
            marker = _marker_host("reset")
            probe = _request(session, "GET", clean_url,
                             headers={header_name: marker}, cancel_event=cancel_event)
            if probe is None:
                continue
            where = _reset_marker_context(probe, marker)
            if not where:
                continue
            findings.append(_finding(
                "password_reset_poisoning",
                "Password Reset Poisoning Surface (Untrusted %s Used in Reset Link)"
                % header_name,
                "HIGH", "firm", url, "GET", header_name,
                "GET of the password-reset page with %s: %s reflected the marker "
                "host into the %s, so reset links are built from an untrusted "
                "host header. No reset was submitted and no account was targeted; "
                "the emailed link itself was not observed, hence firm rather than "
                "confirmed." % (header_name, marker, where),
                "CWE-640",
                "Build password-reset links from a configured canonical host; "
                "ignore X-Forwarded-Host/Host for link generation and validate "
                "the Host header against an allowlist.",
                poc_headers={header_name: marker}, poc_url=clean_url,
            ))
            break
    return findings


# --------------------------------------------------------------------------
# 4. OAuth flow abuse (authorization-endpoint differential, GET only)
# --------------------------------------------------------------------------

_OAUTH_EVIL_HOST = "ws-oauth-check.example"
_OAUTH_REJECT_RE = re.compile(
    r"(invalid_request|invalid_redirect|redirect_uri|unauthorized_client|"
    r"unsupported_response_type|invalid_client|error_description)",
    re.I,
)


def _oauth_params(url):
    params = {}
    for key, val in parse_qsl(urlparse(url).query, keep_blank_values=True):
        params.setdefault(key, val)
    return params


def _oauth_url_with(url, updates, removals=()):
    parsed = urlparse(url)
    pairs = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
             if k not in updates and k not in removals]
    pairs.extend(updates.items())
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params,
                       urlencode(pairs), ""))


def _oauth_rejected(resp):
    if resp is None:
        return True
    if _status(resp) in (400, 401, 403):
        return True
    location = _header(resp, "location")
    if "error=" in location.lower():
        return True
    return bool(_OAUTH_REJECT_RE.search(_body(resp)[:8192])) and _status(resp) >= 400


def _oauth_location_host(resp):
    location = _header(resp, "location")
    if not location:
        return "", ""
    return (urlparse(location).hostname or "").lower(), location


def check_oauth_flow(session, target_url, urls=None, candidate_urls=None,
                     budget=None, cancel_event=None):
    """OAuth authorization-flow abuse checks via GET differential only.

    For each supplied authorization URL (explicit, or a discovered URL that
    already carries ``client_id``/``redirect_uri`` parameters): passive
    ``state``/PKCE hygiene on the URL itself, then mutated GETs with an
    attacker ``redirect_uri`` (and a suffix-host variant when the plain
    attacker host is rejected) and with ``response_type=token``.  Redirects
    are never followed, no login is performed, and no code/token is
    redeemed.  ``confirmed`` requires the authorization server to actually
    redirect to the attacker host (or issue a fragment token); a login page
    that merely accepts the parameters pre-authentication is ``tentative``
    because validation may still happen after login.
    """
    findings = []
    explicit = _urls_from(urls)
    discovered = []
    for url in _urls_from(candidate_urls):
        params = _oauth_params(url)
        path = (urlparse(url).path or "").lower()
        if ("authorize" in path or "oauth" in path) and (
                "client_id" in params or "redirect_uri" in params):
            discovered.append(url)
    candidates = explicit or discovered

    for url in candidates[:_cap("oauth_flow", budget)]:
        _check_cancelled(cancel_event)
        params = _oauth_params(url)
        response_type = (params.get("response_type") or "").lower()
        redirect_uri = params.get("redirect_uri") or ""

        # Passive flow hygiene on the supplied authorization URL itself.
        if response_type and "state" not in params:
            findings.append(_finding(
                "oauth_flow", "OAuth Authorization Request Missing 'state' Parameter",
                "MEDIUM", "firm", url, "GET", "state",
                "The discovered authorization request (response_type=%s) carries no "
                "'state' value, so the client cannot bind the callback to the "
                "browser session that started the flow (login CSRF surface)."
                % response_type,
                "CWE-352",
                "Generate an unguessable per-flow 'state', store it in the session, "
                "and validate it on the callback (RFC 9700).",
            ))
        if "code" in response_type.split():
            if "code_challenge" not in params:
                findings.append(_finding(
                    "oauth_flow", "OAuth Authorization Code Flow Without PKCE",
                    "MEDIUM", "tentative", url, "GET", "code_challenge",
                    "The discovered authorization code request carries no PKCE "
                    "code_challenge. For a public client this leaves intercepted "
                    "codes redeemable; client type is unknown from the URL alone, "
                    "hence tentative.",
                    "CWE-757",
                    "Require PKCE with S256 for all authorization code flows "
                    "(RFC 9700 / OAuth 2.1).",
                ))
            elif (params.get("code_challenge_method") or "").lower() == "plain":
                findings.append(_finding(
                    "oauth_flow", "OAuth PKCE 'plain' Method in Authorization Request",
                    "MEDIUM", "firm", url, "GET", "code_challenge_method",
                    "The authorization request uses code_challenge_method=plain, "
                    "which exposes the verifier equivalent in the request and "
                    "defeats PKCE interception protection.",
                    "CWE-757",
                    "Restrict PKCE to S256 and reject 'plain' at the authorization "
                    "server.",
                ))

        baseline = _request(session, "GET", _strip_sensitive_query(url),
                            cancel_event=cancel_event)
        if baseline is None or _oauth_rejected(baseline):
            continue  # flow not reachable/valid pre-auth: probes inconclusive

        # Open-redirect chaining already present in the baseline hop: the
        # authorization server bounces to a same-host login URL that carries
        # an attacker redirect target in a return/next parameter.
        base_host, base_location = _oauth_location_host(baseline)
        if base_location and _OAUTH_EVIL_HOST in base_location:
            findings.append(_finding(
                "oauth_flow", "OAuth Open-Redirect Chaining via Authorization Endpoint",
                "HIGH", "firm", url, "GET", "redirect_uri",
                "The authorization endpoint redirected to a URL carrying the "
                "attacker host %s in a return/next parameter, chaining the login "
                "flow into an open redirect. The redirect was not followed."
                % _OAUTH_EVIL_HOST,
                "CWE-601",
                "Validate redirect targets against an exact allowlist at every "
                "hop, including login return URLs.",
            ))

        if redirect_uri:
            evil_uri = "https://%s/callback" % _OAUTH_EVIL_HOST
            variants = [evil_uri]
            orig_host = (urlparse(redirect_uri).hostname or "").lower()
            if orig_host and orig_host != _OAUTH_EVIL_HOST:
                variants.append("https://%s.%s/callback" % (orig_host, _OAUTH_EVIL_HOST))
            for variant in variants:
                _check_cancelled(cancel_event)
                probe_url = _oauth_url_with(url, {"redirect_uri": variant})
                probe = _request(session, "GET", probe_url, cancel_event=cancel_event)
                if probe is None or _oauth_rejected(probe):
                    continue  # this variant was rejected; try the next shape
                loc_host, location = _oauth_location_host(probe)
                if loc_host == _OAUTH_EVIL_HOST or loc_host.endswith("." + _OAUTH_EVIL_HOST):
                    findings.append(_finding(
                        "oauth_flow",
                        "OAuth redirect_uri Validation Bypass (Attacker Redirect Accepted)",
                        "CRITICAL", "confirmed", url, "GET", "redirect_uri",
                        "Authorization request with redirect_uri=%s was answered with "
                        "a redirect to the attacker host (%s), proving the "
                        "authorization server does not enforce an exact redirect_uri "
                        "allowlist. The redirect was not followed and no code was "
                        "redeemed." % (variant, _redact_url(location)[:160]),
                        "CWE-601",
                        "Enforce exact-match redirect_uri allowlists per client "
                        "(RFC 9700); reject suffix/subdomain/path variants.",
                        poc_url=probe_url,
                    ))
                elif _status(probe) in (200, 301, 302, 303, 307, 308):
                    findings.append(_finding(
                        "oauth_flow",
                        "OAuth redirect_uri Possibly Unvalidated (Accepted Pre-Login)",
                        "HIGH", "tentative", url, "GET", "redirect_uri",
                        "Authorization request with redirect_uri=%s was not rejected "
                        "before login (HTTP %d, same shape as the baseline). "
                        "Validation may still occur after authentication, which was "
                        "not performed, so this is tentative; confirm with a test "
                        "account whether a code is delivered to the attacker host."
                        % (variant, _status(probe)),
                        "CWE-601",
                        "Validate redirect_uri against an exact allowlist before "
                        "rendering the login/consent page.",
                        poc_url=probe_url,
                    ))
                break  # accepted (or ambiguous) once is enough per flow

        if "code" in response_type.split():
            probe_url = _oauth_url_with(url, {"response_type": "token"})
            probe = _request(session, "GET", probe_url, cancel_event=cancel_event)
            if probe is not None and not _oauth_rejected(probe):
                _loc_host, location = _oauth_location_host(probe)
                if "access_token=" in location:
                    findings.append(_finding(
                        "oauth_flow",
                        "OAuth Implicit Flow Token Issuance via response_type Downgrade",
                        "HIGH", "confirmed", url, "GET", "response_type",
                        "Rewriting response_type=code to response_type=token produced "
                        "a redirect carrying an access_token in the fragment, proving "
                        "the deprecated implicit flow is enabled for this client. "
                        "The token was not used and is redacted here.",
                        "CWE-757",
                        "Disable implicit/hybrid token response types; require "
                        "authorization code flow with PKCE (RFC 9700).",
                        poc_url=probe_url,
                    ))
                elif _status(probe) in (200, 301, 302, 303, 307, 308):
                    findings.append(_finding(
                        "oauth_flow",
                        "OAuth response_type Downgrade Possibly Accepted (Pre-Login)",
                        "MEDIUM", "tentative", url, "GET", "response_type",
                        "response_type=token was not rejected before login (HTTP %d). "
                        "Token issuance after authentication was not tested, so "
                        "implicit-flow enablement is tentative."
                        % _status(probe),
                        "CWE-757",
                        "Reject token/hybrid response types for code-flow clients "
                        "before rendering login/consent.",
                        poc_url=probe_url,
                    ))
    return findings


# --------------------------------------------------------------------------
# 5. GraphQL mutation authz (introspection + benign marker mutation only)
# --------------------------------------------------------------------------

_GQL_INTROSPECTION = (
    "{__schema{queryType{name fields{name}} "
    "mutationType{name fields{name args{name type{kind name ofType{kind name}}}} "
    "type{kind name ofType{kind name}}}}}}"
)
_GQL_BENIGN_MUTATIONS = frozenset((
    "ping", "echo", "noop", "healthcheck", "wsping", "wsecho", "testping",
    "heartbeat", "health",
))
_GQL_SENSITIVE_MUTATION_RE = re.compile(
    r"(delete|remove|destroy|update|edit|create|add|set|admin|transfer|"
    r"payment|pay|withdraw|deposit|role|permission|password|reset|invite|"
    r"approve|reject|refund|charge|grant|revoke|disable|enable|ban|"
    r"checkout|order|balance|credit|debit|promote|demote)",
    re.I,
)
_GQL_SCALAR_TYPES = frozenset(("String", "Boolean", "Int", "Float", "ID"))


def _gql_post(session, url, query, cancel_event=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    body = json.dumps({"query": query})
    resp = _request(session, "POST", url, headers=headers, body=body,
                    cancel_event=cancel_event)
    if resp is None:
        return None, body
    try:
        data = json.loads(_body(resp))
    except Exception:
        data = None
    return (resp, data if isinstance(data, dict) else None), body


def _gql_mutation_fields(data):
    """Mutation field specs [{name,args,type}] from an introspection reply."""
    if not isinstance(data, dict):
        return None
    schema = ((data.get("data") or {}).get("__schema")) or {}
    if not schema:
        return None
    mutation_type = schema.get("mutationType") or {}
    fields = mutation_type.get("fields")
    if not isinstance(fields, list):
        return []
    return [f for f in fields if isinstance(f, dict) and f.get("name")]


def _gql_type_name(type_obj):
    node = type_obj or {}
    while isinstance(node, dict) and not node.get("name"):
        node = node.get("ofType") or {}
    return node.get("name") if isinstance(node, dict) else None


def _gql_benign_mutation_query(field, marker):
    """Build a benign marker mutation, or None when the shape is not clearly safe.

    Clearly safe means: allowlisted name, and either no arguments or a
    single optional String argument we can fill with the inert marker.
    Required/unknown-typed arguments are never synthesized.
    """
    name = field.get("name") or ""
    if name.lower() not in _GQL_BENIGN_MUTATIONS:
        return None
    args = [a for a in (field.get("args") or []) if isinstance(a, dict)]
    arg_clause = ""
    if len(args) == 1:
        arg = args[0]
        type_obj = arg.get("type") or {}
        if type_obj.get("kind") == "NON_NULL" or _gql_type_name(type_obj) != "String":
            return None
        arg_clause = '(%s: "%s")' % (arg.get("name"), marker)
    elif args:
        return None
    return_type = _gql_type_name(field.get("type"))
    selection = "" if return_type in _GQL_SCALAR_TYPES else " { __typename }"
    return "mutation { %s%s%s }" % (name, arg_clause, selection)


def check_graphql_mutation_authz(session, target_url, endpoints=None,
                                 candidate_urls=None, unauth_session=None,
                                 secondary_session=None, budget=None,
                                 cancel_event=None):
    """GraphQL mutation authorization check without destructive mutations.

    Introspects with the primary session and with an unauthenticated (or
    caller-supplied secondary) session, then executes only an allowlisted
    benign marker mutation (``ping``/``echo``/...) under the lower-privilege
    session.  Sensitive mutations named by the schema are never executed.

    * Benign mutation executes unauthenticated while sensitive mutations
      exist in the same schema -> ``HIGH/firm`` (mutation execution is not
      gated; the sensitive operations themselves were not run).
    * Unauthenticated introspection alone exposes sensitive mutations ->
      ``MEDIUM/tentative``.
    * A public benign mutation with no sensitive siblings, or a schema only
      visible to the primary session, produces no finding.
    """
    findings = []
    explicit = _urls_from(endpoints)
    hinted = [u for u in _urls_from(candidate_urls)
              if "graphql" in (urlparse(u).path or "").lower()]
    candidates = explicit or hinted
    if not candidates:
        origin = "%s://%s" % (urlparse(target_url).scheme, urlparse(target_url).netloc)
        candidates = [urljoin(origin + "/", "graphql"),
                      urljoin(origin + "/", "api/graphql")]
    candidates = [u for u in candidates if _related_host(target_url, u)]

    lower = secondary_session or unauth_session
    lower_label = "secondary-session" if secondary_session is not None else "unauthenticated"
    owns_lower = lower is None
    if owns_lower:
        lower = _clone_session(session, authenticated=False, cancel_event=cancel_event)
    try:
        for url in candidates[:_cap("graphql_mutation_authz", budget)]:
            _check_cancelled(cancel_event)
            primary, _body_text = _gql_post(session, url, _GQL_INTROSPECTION,
                                            cancel_event=cancel_event)
            primary_fields = _gql_mutation_fields(primary[1]) if primary else None
            lower_res, _ = _gql_post(lower, url, _GQL_INTROSPECTION,
                                     cancel_event=cancel_event)
            lower_fields = _gql_mutation_fields(lower_res[1]) if lower_res else None
            if primary_fields is None and lower_fields is None:
                continue  # not a GraphQL endpoint / introspection unavailable

            schema_fields = primary_fields if primary_fields is not None else lower_fields
            sensitive = [f["name"] for f in schema_fields or []
                         if _GQL_SENSITIVE_MUTATION_RE.search(f["name"])
                         and f["name"].lower() not in _GQL_BENIGN_MUTATIONS]
            if not sensitive:
                continue
            lower_sees_schema = lower_fields is not None
            lower_sensitive = [f["name"] for f in lower_fields or []
                               if f["name"] in sensitive]

            benign = None
            benign_query = None
            marker = _marker("wsgql")
            for field in schema_fields or []:
                benign_query = _gql_benign_mutation_query(field, marker)
                if benign_query:
                    benign = field
                    break

            executed = False
            marker_echoed = False
            if benign_query:
                res, _ = _gql_post(lower, url, benign_query, cancel_event=cancel_event)
                if res and _status(res[0]) == 200 and isinstance(res[1], dict):
                    data = res[1].get("data") or {}
                    value = data.get(benign["name"]) if isinstance(data, dict) else None
                    if value is not None and not res[1].get("errors"):
                        executed = True
                        marker_echoed = marker in json.dumps(value)

            if executed and lower_label == "unauthenticated":
                findings.append(_finding(
                    "graphql_mutation_authz",
                    "GraphQL Mutations Executable Without Authentication",
                    "HIGH", "firm", url, "POST", benign["name"],
                    "Benign marker mutation '%s' executed successfully without "
                    "authentication%s, while the same schema exposes sensitive "
                    "mutation(s): %s. The sensitive mutations were not executed, "
                    "so their individual authorization is inferred from the "
                    "ungated mutation path, hence firm rather than confirmed."
                    % (benign["name"],
                       " and echoed the inert marker" if marker_echoed else "",
                       ", ".join(sensitive[:6])),
                    "CWE-862",
                    "Require authentication and per-field authorization on every "
                    "mutation resolver; do not rely on hiding the schema.",
                    poc_headers={"Content-Type": "application/json"},
                    poc_body=json.dumps({"query": benign_query}),
                ))
            elif lower_sees_schema and lower_sensitive:
                findings.append(_finding(
                    "graphql_mutation_authz",
                    "GraphQL Sensitive Mutations Exposed to %s Introspection"
                    % lower_label.replace("-", " ").title(),
                    "MEDIUM", "tentative", url, "POST", "mutationType",
                    "%s introspection exposes sensitive mutation(s): %s. No "
                    "sensitive mutation was executed and no clearly-safe benign "
                    "marker mutation proved ungated execution, so mutation "
                    "authorization itself is unproven."
                    % (lower_label, ", ".join(lower_sensitive[:6])),
                    "CWE-862",
                    "Disable introspection for unauthenticated clients in "
                    "production and enforce per-mutation authorization.",
                    poc_headers={"Content-Type": "application/json"},
                    poc_body=json.dumps({"query": _GQL_INTROSPECTION}),
                ))
    finally:
        if owns_lower:
            lower.close()
    return findings


# --------------------------------------------------------------------------
# 6. WebSocket authz (handshake differential + benign ping/marker frames)
# --------------------------------------------------------------------------

_WS_SENSITIVE_PATH = (
    "/admin", "/internal", "/private", "/user", "/account", "/profile",
    "/chat", "/message", "/notify", "/notification", "/order", "/stream",
    "/events", "/cable", "/graphql", "/ws/auth", "/ws/me",
)
_WS_FOREIGN_ORIGIN = "https://ws-origin-check.example"
_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_WS_SENSITIVE_KEYS = ("userid", "user_id", "email", "token", "session",
                      "account", "balance", "role", "admin")


def _ws_frame(opcode, payload):
    """Encode one masked client frame (RFC 6455 requires client masking)."""
    mask = os.urandom(4)
    length = len(payload)
    if length < 126:
        header = bytes([0x80 | opcode, 0x80 | length])
    elif length < 65536:
        header = bytes([0x80 | opcode, 0x80 | 126]) + length.to_bytes(2, "big")
    else:
        header = bytes([0x80 | opcode, 0x80 | 127]) + length.to_bytes(8, "big")
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return header + mask + masked


def _ws_read_frame(sock, buffer, timeout):
    """Read one server frame; returns (opcode, payload, rest_buffer) or (None, b'', buffer)."""
    sock.settimeout(timeout)

    def _fill(needed, buf):
        while len(buf) < needed:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("closed")
            buf += chunk
        return buf

    try:
        buffer = _fill(2, buffer)
        opcode = buffer[0] & 0x0F
        masked = bool(buffer[1] & 0x80)
        length = buffer[1] & 0x7F
        offset = 2
        if length == 126:
            buffer = _fill(4, buffer)
            length = int.from_bytes(buffer[2:4], "big")
            offset = 4
        elif length == 127:
            buffer = _fill(10, buffer)
            length = int.from_bytes(buffer[2:10], "big")
            offset = 10
        if length > 65536:
            return None, b"", b""
        mask = b""
        if masked:
            buffer = _fill(offset + 4, buffer)
            mask = buffer[offset:offset + 4]
            offset += 4
        buffer = _fill(offset + length, buffer)
        payload = buffer[offset:offset + length]
        rest = buffer[offset + length:]
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload, rest
    except Exception:
        return None, b"", buffer


def _ws_probe(ws_url, headers=None, origin="", timeout=DEFAULT_TIMEOUT):
    """One RFC 6455 handshake + benign ping/marker exchange; always closes.

    Returns {status, upgraded, pong, marker_echo, data_keys, payload_len}.
    Only a protocol ping frame and a ``{"type":"ping","marker":...}`` text
    frame are sent; payloads received are classified by key names/length
    only and never copied into findings.
    """
    result = {"status": 0, "upgraded": False, "pong": False,
              "marker_echo": False, "data_keys": [], "payload_len": 0}
    parsed = urlparse(ws_url)
    scheme = (parsed.scheme or "ws").lower()
    if scheme == "http":
        scheme = "ws"
    elif scheme == "https":
        scheme = "wss"
    if scheme not in ("ws", "wss") or not parsed.hostname:
        return result
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "wss" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = "%s?%s" % (path, parsed.query)
    host_hdr = host if (port, scheme) in ((80, "ws"), (443, "wss")) else "%s:%d" % (host, port)
    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    lines = [
        "GET %s HTTP/1.1" % path,
        "Host: %s" % host_hdr,
        "Upgrade: websocket",
        "Connection: Upgrade",
        "Sec-WebSocket-Key: %s" % ws_key,
        "Sec-WebSocket-Version: 13",
    ]
    if origin:
        lines.append("Origin: %s" % origin)
    for key, val in (headers or {}).items():
        if str(key).lower() in ("host", "upgrade", "connection",
                                "sec-websocket-key", "sec-websocket-version", "origin"):
            continue
        safe = str(val).replace("\r", "").replace("\n", "")
        lines.append("%s: %s" % (key, safe))
    raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", errors="replace")
    probe_timeout = max(0.5, min(float(timeout or DEFAULT_TIMEOUT), 5.0))

    sock = None
    try:
        raw_sock = socket.create_connection((host, port), timeout=probe_timeout)
        if scheme == "wss":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            sock = raw_sock
        sock.settimeout(probe_timeout)
        sock.sendall(raw_req)
        buffer = b""
        while b"\r\n\r\n" not in buffer and len(buffer) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buffer += chunk
        head, _, rest = buffer.partition(b"\r\n\r\n")
        head_lines = head.decode("iso-8859-1", errors="replace").split("\r\n")
        if not head_lines or not head_lines[0].upper().startswith("HTTP/"):
            return result
        parts = head_lines[0].split(" ", 2)
        result["status"] = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        resp_headers = {}
        for line in head_lines[1:]:
            if ":" in line:
                key, val = line.split(":", 1)
                resp_headers[key.strip().lower()] = val.strip()
        expected_accept = base64.b64encode(
            hashlib.sha1((ws_key + _WS_GUID).encode("ascii")).digest()).decode("ascii")
        result["upgraded"] = (
            result["status"] == 101
            and "websocket" in resp_headers.get("upgrade", "").lower()
            and resp_headers.get("sec-websocket-accept", "") == expected_accept
        )
        if not result["upgraded"]:
            return result

        marker = _marker("wsping")

        def _collect(buffer, first_timeout):
            """Read up to 3 frames, classifying pong/data/marker-echo."""
            timeout = first_timeout
            for _ in range(3):
                opcode, payload, buffer = _ws_read_frame(sock, buffer, timeout)
                if opcode is None:
                    break
                if opcode == 0xA:
                    result["pong"] = True
                elif opcode in (0x1, 0x2):
                    result["payload_len"] = max(result["payload_len"], len(payload))
                    text = payload.decode("utf-8", errors="replace").lower()
                    for key in _WS_SENSITIVE_KEYS:
                        if key in text and key not in result["data_keys"]:
                            result["data_keys"].append(key)
                    if marker in text:
                        result["marker_echo"] = True
                elif opcode == 0x8:
                    break
                if result["marker_echo"]:
                    break
                if result["pong"] and not result["data_keys"]:
                    break  # plain pong channel; nothing more expected
                if result["pong"] and result["data_keys"]:
                    break
                timeout = 0.4  # drain a following pong/data frame briefly
            return buffer

        # 1) Protocol ping frame; 2) benign application-level ping marker.
        sock.sendall(_ws_frame(0x9, marker.encode("ascii")))
        rest = _collect(rest, min(probe_timeout, 1.5))
        if not result["pong"] and not result["marker_echo"]:
            sock.sendall(_ws_frame(0x1, json.dumps(
                {"type": "ping", "marker": marker}).encode("utf-8")))
            rest = _collect(rest, min(probe_timeout, 1.5))
        try:
            sock.sendall(_ws_frame(0x8, b""))
            sock.shutdown(socket.SHUT_WR)
            sock.settimeout(0.3)
            while sock.recv(4096):
                pass
        except Exception:
            pass
        return result
    except Exception:
        return result
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _ws_auth_headers(session, host):
    headers = dict(getattr(session, "default_headers", None) or {})
    try:
        cookies = session.get_cookies(host) if host else {}
    except Exception:
        cookies = {}
    if cookies:
        jar = "; ".join("%s=%s" % (k, v) for k, v in cookies.items())
        existing = headers.get("Cookie", "")
        headers["Cookie"] = ("%s; %s" % (existing, jar)).strip("; ") if existing else jar
    return headers


def check_websocket_authz(session, target_url, urls=None, candidate_urls=None,
                          budget=None, cancel_event=None):
    """WebSocket authorization: auth/Origin handshake differential + ping.

    Baseline handshake uses the session's credentials and a trusted Origin.
    Then, bounded per endpoint: an unauthenticated handshake (when the
    session is authenticated) and a foreign-Origin handshake.  Only ping
    frames / a benign ping marker are sent after upgrade; no subscription
    or data request is made, so ``confirmed`` is reserved for cookie-auth
    CSWSH (foreign Origin accepted) and for unauthenticated channels that
    immediately push data carrying sensitive key names.
    """
    findings = []
    explicit = _urls_from(urls)
    discovered = [u for u in _urls_from(candidate_urls)
                  if urlparse(u).scheme.lower() in ("ws", "wss")]
    candidates = [u for u in (explicit or discovered) if _related_host(target_url, u)]
    parsed_target = urlparse(target_url)
    trusted_origin = "%s://%s" % (parsed_target.scheme or "https", parsed_target.netloc)
    timeout = getattr(session, "timeout", DEFAULT_TIMEOUT)

    for ws_url in candidates[:_cap("websocket_authz", budget)]:
        _check_cancelled(cancel_event)
        parsed = urlparse(ws_url)
        auth_headers = _ws_auth_headers(session, (parsed.hostname or "").lower())
        has_cookie = bool(auth_headers.get("Cookie"))
        has_auth = has_cookie or any(
            str(k).lower() in ("authorization", "x-api-key") for k in auth_headers)
        http_equiv = ws_url.replace("wss://", "https://", 1).replace("ws://", "http://", 1)
        poc_base = {
            "Upgrade": "websocket", "Connection": "Upgrade",
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
        }
        sensitive_path = any(hint in (parsed.path or "").lower()
                             for hint in _WS_SENSITIVE_PATH)

        baseline = _ws_probe(ws_url, headers=auth_headers if has_auth else {},
                             origin=trusted_origin, timeout=timeout)
        if not baseline["upgraded"]:
            continue

        unauth_finding = False
        if has_auth:
            unauth = _ws_probe(ws_url, headers={}, origin=trusted_origin, timeout=timeout)
            if unauth["upgraded"] and (sensitive_path or unauth["data_keys"]):
                unauth_finding = True
                if unauth["data_keys"]:
                    severity, confidence = "HIGH", "confirmed"
                    detail = ("the server immediately pushed a %d-byte data frame "
                              "carrying sensitive key name(s): %s (values not "
                              "recorded)" % (unauth["payload_len"],
                                             ", ".join(unauth["data_keys"][:4])))
                else:
                    severity, confidence = "MEDIUM", "firm"
                    detail = ("the channel answered a benign ping%s; application-level "
                              "auth on first message was not tested because no data "
                              "request is sent by this checker"
                              % (" (pong/marker echo)" if (unauth["pong"] or unauth["marker_echo"]) else ""))
                findings.append(_finding(
                    "websocket_authz",
                    "Unauthenticated WebSocket Channel Accepted",
                    severity, confidence, ws_url, "GET", "Sec-WebSocket-Key",
                    "Sensitive WebSocket path '%s' accepted an HTTP 101 upgrade "
                    "without session cookies or Authorization headers (authenticated "
                    "baseline also upgrades), and %s."
                    % (parsed.path or "/", detail),
                    "CWE-862",
                    "Authenticate the WebSocket handshake (and re-check authorization "
                    "per channel/message); reject unauthenticated upgrades on "
                    "sensitive paths.",
                    poc_headers=dict(poc_base), poc_url=http_equiv,
                ))

        foreign_headers = {"Cookie": auth_headers["Cookie"]} if has_cookie else (
            auth_headers if has_auth else {})
        foreign = _ws_probe(ws_url, headers=foreign_headers,
                            origin=_WS_FOREIGN_ORIGIN, timeout=timeout)
        if foreign["upgraded"]:
            if has_cookie:
                findings.append(_finding(
                    "websocket_authz",
                    "WebSocket Missing Origin Validation (CSWSH)",
                    "HIGH", "confirmed", ws_url, "GET", "Origin",
                    "Cookie-authenticated WebSocket handshake accepted foreign "
                    "Origin '%s' with HTTP 101 and answered a benign ping, so a "
                    "cross-site page can open this channel with the victim's "
                    "cookies." % _WS_FOREIGN_ORIGIN,
                    "CWE-1385",
                    "Validate Origin against an exact allowlist on the WebSocket "
                    "handshake and require a per-session token for cookie auth.",
                    poc_headers=dict(poc_base, Origin=_WS_FOREIGN_ORIGIN,
                                     Cookie=auth_headers.get("Cookie", "")),
                    poc_url=http_equiv,
                ))
            elif not unauth_finding and sensitive_path:
                findings.append(_finding(
                    "websocket_authz",
                    "WebSocket Permissive Cross-Origin Handshake",
                    "MEDIUM", "tentative", ws_url, "GET", "Origin",
                    "WebSocket handshake on sensitive path '%s' accepted foreign "
                    "Origin '%s' with HTTP 101. No cookie authentication was "
                    "available to prove cross-site hijacking, hence tentative."
                    % (parsed.path or "/", _WS_FOREIGN_ORIGIN),
                    "CWE-1385",
                    "Enforce an explicit Origin allowlist on WebSocket handshakes.",
                    poc_headers=dict(poc_base, Origin=_WS_FOREIGN_ORIGIN),
                    poc_url=http_equiv,
                ))
    return findings


# --------------------------------------------------------------------------
# 7. JWT weak secret (offline HMAC verification only)
# --------------------------------------------------------------------------

# Small built-in candidate list of notoriously weak/default HMAC secrets.
# Verification is local-only; nothing is ever sent to the target.
JWT_WEAK_SECRETS = (
    "", "secret", "password", "123456", "12345678", "123456789", "qwerty",
    "letmein", "admin", "changeme", "default", "test", "testing", "demo",
    "jwtsecret", "jwt-secret", "jwt_secret", "supersecret", "super-secret",
    "mysecret", "my-secret", "secretkey", "secret-key", "secret_key",
    "your-secret", "your_secret", "your-256-bit-secret", "your_jwt_secret",
    "your-jwt-secret", "signingkey", "signing-key", "signing_key",
    "privatekey", "private-key", "private_key", "keyboardcat", "shhhhh",
    "shhhh", "hush", "s3cr3t", "s3cret", "p@ssw0rd", "passw0rd", "password1",
    "password123", "admin123", "root", "toor", "welcome", "login", "auth",
    "token", "jwt", "hs256", "hmac", "key", "keys", "master", "god",
    "monkey", "dragon", "football", "baseball", "iloveyou", "sunshine",
    "princess", "charlie", "superman", "batman", "trustno1", "starwars",
    "whatever", "freedom", "hello", "world", "example", "sample", "dev",
    "development", "staging", "production", "prod", "local", "localhost",
    "app", "application", "server", "backend", "frontend", "api", "api-key",
    "apikey", "api_secret", "client_secret", "clientsecret", "sharedsecret",
    "shared-secret", "verysecret", "topsecret", "top-secret", "ultrasecret",
    "mega-secret", "secret123", "secret1234", "password1234", "qwerty123",
    "abc123", "123123", "111111", "000000", "654321", "7777777", "88888888",
    "pass", "pass123", "secretpass", "jwtpass", "tokensecret", "authsecret",
    "sessionsecret", "session-secret", "cookiesecret", "cookie-secret",
    "express-secret", "django-insecure", "flask-secret", "laravel",
    "rails", "spring", "node", "nodejs", "express", "fastapi", "web-sentinel",
    "websentinel", "sentinel", "security", "secure", "insecure", "unsafe",
    "weak", "weaksecret", "guessable", "dictionary", "cracked", "pwned",
)
_JWT_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
                  "HS512": hashlib.sha512}


def _mask_secret(secret):
    if not secret:
        return "(empty secret)"
    return "%s*** (len=%d)" % (secret[:1], len(secret))


def _b64url_decode(segment):
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def check_jwt_weak_secret(tokens, target_url="", extra_candidates=None,
                          budget=None, cancel_event=None):
    """Offline HMAC weak-secret verification for observed JWTs.

    ``tokens`` items are strings or ``{"token": ..., "source": ...}`` dicts
    (the shape ``core.auth.extract_bearer_or_jwt_tokens`` returns).  Only
    HS256/HS384/HS512 tokens are tested, against the small built-in
    ``JWT_WEAK_SECRETS`` list plus a few target-derived candidates (host
    labels) and caller-supplied ``extra_candidates``.  No network request
    is made.  The recovered secret is masked in the finding and never
    appears in evidence or PoC output.
    """
    findings = []
    items = []
    seen = set()
    for item in tokens or []:
        if isinstance(item, dict):
            token = str(item.get("token") or "").strip()
            source = str(item.get("source") or "Observed token")
        else:
            token = str(item or "").strip()
            source = "Observed token"
        if token and token not in seen:
            seen.add(token)
            items.append((token, source))

    candidates = list(JWT_WEAK_SECRETS)
    host = (urlparse(target_url).hostname or "").lower() if target_url else ""
    if host:
        candidates.extend([host, host.split(".")[0]])
    for extra in extra_candidates or []:
        if isinstance(extra, str) and extra not in candidates:
            candidates.append(extra)

    for token, source in items[:_cap("jwt_weak_secret", budget)]:
        _check_cancelled(cancel_event)
        parts = token.split(".")
        if len(parts) != 3:
            continue
        try:
            header = json.loads(_b64url_decode(parts[0]).decode("utf-8", "replace"))
            signature = _b64url_decode(parts[2])
        except Exception:
            continue
        if not isinstance(header, dict):
            continue
        alg = str(header.get("alg") or "").upper()
        digest = _JWT_HMAC_ALGS.get(alg)
        if digest is None or not signature:
            continue
        signing_input = ("%s.%s" % (parts[0], parts[1])).encode("ascii")
        matched = None
        for candidate in candidates:
            expected = hmac.new(candidate.encode("utf-8"), signing_input, digest).digest()
            if hmac.compare_digest(expected, signature):
                matched = candidate
                break
        if matched is None:
            continue
        findings.append(_finding(
            "jwt_weak_secret",
            "JWT Signed With Weak/Guessable HMAC Secret (%s)" % alg,
            "CRITICAL", "confirmed", target_url or source, "GET", "JWT signature",
            "Offline HMAC verification (%s) matched a weak/default secret from "
            "the built-in candidate list: %s (masked; full value intentionally "
            "not recorded). Anyone can forge tokens for any subject/role. "
            "Source: %s. No online brute force was performed."
            % (alg, _mask_secret(matched), source),
            "CWE-321",
            "Rotate to a high-entropy secret (>=256 bits from a CSPRNG) or an "
            "asymmetric algorithm (RS256/ES256), and invalidate existing tokens.",
            poc_headers={"Authorization": "Bearer <REDACTED_JWT>"},
            poc_url=target_url or "https://target.example/",
        ))
    return findings


# --------------------------------------------------------------------------
# 8. Second-order injection (inert marker + safe SSTI arithmetic)
# --------------------------------------------------------------------------

_SECOND_ORDER_PARAM_HINTS = (
    "name", "title", "comment", "bio", "description", "profile", "display",
    "search", "query", "q", "keyword", "message", "text", "content", "label",
    "nickname", "username", "subject", "feedback", "review", "note",
)
_SECOND_ORDER_SKIP_PARAMS = frozenset((
    "password", "passwd", "token", "api_key", "apikey", "secret", "role",
    "is_admin", "admin", "email", "id", "user_id",
))
_SECOND_ORDER_SKIP_PATH = ("delete", "admin", "transfer", "payment", "withdraw",
                           "password", "reset", "login", "logout")
_OBSERVATION_HINTS = ("profile", "dashboard", "comment", "search", "result",
                      "feed", "home", "account", "user", "post", "review")
# Same distinct-arithmetic style as modules.dast_scanner.SSTI_PROBES so a
# coincidental number already on the page cannot cause a false hit.
_SECOND_ORDER_ARITHMETIC = ((71, "5041"), (73, "5329"), (79, "6241"))


def check_second_order_injection(session, target_url, vectors=None,
                                 observation_urls=None, candidate_urls=None,
                                 budget=None, cancel_event=None):
    """Second-order stored-input / SSTI check with an inert unique marker.

    Submits ``<marker>{{71*71}}`` (arithmetic chosen so its result is absent
    from the baseline observation pages) through an already-discovered
    write vector, then reads already-discovered observation pages:

    * marker present, arithmetic result present, literal template absent on
      another page -> ``CRITICAL/confirmed`` second-order SSTI;
    * marker + literal template rendered -> ``MEDIUM/tentative`` stored
      rendering surface (injection not proven);
    * marker alone rendered -> ``LOW/tentative`` stored-input surface;
    * marker only in the immediate submission response (reflection) or
      nowhere -> no finding.

    Sensitive parameters/paths are skipped, sibling fields are preserved
    unchanged, and no data-access payload is used.
    """
    findings = []
    write_vectors = []
    for vec in vectors or []:
        if not isinstance(vec, dict) or not vec.get("url") or not vec.get("param"):
            continue
        if not _same_netloc(target_url, vec["url"]):
            continue
        method = str(vec.get("method") or "GET").upper()
        if method not in ("POST", "PUT", "PATCH"):
            continue
        param = str(vec["param"]).lower()
        path = (urlparse(vec["url"]).path or "").lower()
        if param in _SECOND_ORDER_SKIP_PARAMS:
            continue
        if any(hint in path for hint in _SECOND_ORDER_SKIP_PATH):
            continue
        write_vectors.append(vec)
    # Prefer parameters that plausibly get stored and re-rendered.
    write_vectors.sort(key=lambda v: 0 if any(
        hint in str(v.get("param", "")).lower() for hint in _SECOND_ORDER_PARAM_HINTS) else 1)
    write_vectors = write_vectors[:_cap("second_order_injection", budget)]
    if not write_vectors:
        return findings

    observations = [u for u in _urls_from(observation_urls)
                    if _same_netloc(target_url, u)]
    if not observations:
        observations = [u for u in _urls_from(candidate_urls)
                        if _same_netloc(target_url, u)
                        and any(hint in (urlparse(u).path or "").lower()
                                for hint in _OBSERVATION_HINTS)]
    observations = [_strip_sensitive_query(u) for u in observations[:MAX_OBSERVATION_URLS]]
    if not observations:
        return findings  # nowhere to observe: second-order cannot be proven

    baseline_bodies = {}
    for obs_url in observations:
        resp = _request(session, "GET", obs_url, cancel_event=cancel_event)
        baseline_bodies[obs_url] = _body(resp)
    arithmetic = None
    for factor, expected in _SECOND_ORDER_ARITHMETIC:
        if all(expected not in body for body in baseline_bodies.values()):
            arithmetic = (factor, expected)
            break
    if arithmetic is None:
        return findings
    factor, expected = arithmetic
    template = "{{%d*%d}}" % (factor, factor)

    for vector in write_vectors:
        _check_cancelled(cancel_event)
        marker = _marker("ws2nd")
        payload = marker + template
        _resp, poc_url, poc_body = _send_vector(session, vector, payload,
                                                cancel_event=cancel_event)
        verdict = None
        for obs_url in observations:
            resp = _request(session, "GET", obs_url, cancel_event=cancel_event)
            body = _body(resp)
            if marker not in body:
                continue
            if expected in body and template not in body:
                verdict = ("confirmed", obs_url)
                break
            if template in body:
                verdict = verdict or ("literal", obs_url)
            else:
                verdict = verdict or ("marker", obs_url)
        if verdict is None:
            # Template syntax may have been stripped on storage; one plain
            # marker attempt distinguishes "not stored" from "stored inert".
            plain = _marker("ws2nd")
            _send_vector(session, vector, plain, cancel_event=cancel_event)
            for obs_url in observations:
                resp = _request(session, "GET", obs_url, cancel_event=cancel_event)
                if plain in _body(resp):
                    marker, payload = plain, plain
                    verdict = ("marker", obs_url)
                    break
        if verdict is None:
            continue
        kind, obs_url = verdict
        method = str(vector.get("method") or "POST").upper()
        if kind == "confirmed":
            findings.append(_finding(
                "second_order_injection",
                "Second-Order Server-Side Template Injection (Stored)",
                "CRITICAL", "confirmed", vector["url"], method, vector["param"],
                "Stored payload '%s' submitted via parameter '%s' was rendered on "
                "%s with the template expression evaluated to %s and the literal "
                "expression absent, proving stored input reaches a template "
                "engine on another page. Only safe arithmetic was used; no data "
                "access was attempted."
                % (payload, vector["param"], _redact_url(obs_url), expected),
                "CWE-94",
                "Never render stored user input as a template; use autoescaping "
                "and pass user data as template variables, not template source.",
                poc_body=poc_body, poc_url=poc_url,
            ))
        elif kind == "literal":
            findings.append(_finding(
                "second_order_injection",
                "Stored Input Rendered on Another Page (Second-Order Surface)",
                "MEDIUM", "tentative", vector["url"], method, vector["param"],
                "Stored marker payload '%s' submitted via parameter '%s' was "
                "rendered literally (template expression unevaluated) on %s. "
                "Stored rendering is proven, but injection/execution is not; "
                "review output encoding and downstream sinks for this field."
                % (payload, vector["param"], _redact_url(obs_url)),
                "CWE-79",
                "Contextually encode stored input on every rendering page and "
                "audit downstream sinks (templates, SQL, shell, logs).",
                poc_body=poc_body, poc_url=poc_url,
            ))
        else:
            findings.append(_finding(
                "second_order_injection",
                "Stored Marker Rendered on Another Page (Second-Order Surface)",
                "LOW", "tentative", vector["url"], method, vector["param"],
                "Inert stored marker submitted via parameter '%s' was rendered on "
                "%s without the template expression, proving a stored-input "
                "rendering path but not injection. Review encoding/sinks for "
                "this field." % (vector["param"], _redact_url(obs_url)),
                "CWE-79",
                "Contextually encode stored input on every rendering page and "
                "audit downstream sinks (templates, SQL, shell, logs).",
                poc_body=poc_body, poc_url=poc_url,
            ))
    return findings


# --------------------------------------------------------------------------
# Runner (single entrypoint; returns a list of finding dicts)
# --------------------------------------------------------------------------

def run_critical_checks(
    target_url,
    session=None,
    vectors=None,
    candidate_urls=None,
    context=None,
    race_candidates=None,
    cache_urls=None,
    password_reset_urls=None,
    oauth_urls=None,
    graphql_endpoints=None,
    websocket_urls=None,
    observed_tokens=None,
    second_order_vectors=None,
    observation_urls=None,
    unauth_session=None,
    secondary_session=None,
    checks=None,
    budgets=None,
    proxy=None,
    timeout=DEFAULT_TIMEOUT,
    cancel_event=None,
):
    """Run the bounded critical-surface checkers; return ``list[dict]``.

    Inputs mirror the existing pipeline shapes: ``session`` is a
    ``PersistentSession`` (created/closed here when omitted), ``vectors``
    are DAST vectors ``{method,url,param,sibling_fields,content_type}``,
    ``candidate_urls`` are crawled URLs, and ``observed_tokens`` are JWT
    strings or ``{"token","source"}`` dicts.  Checker-specific inputs may
    be passed as keyword arguments or bundled in ``context`` under the same
    names (explicit keywords win); ``context`` may also carry
    ``candidate_urls``/``vectors``/``observed_tokens``.

    ``checks`` optionally restricts the run to a subset of ``CHECKS`` ids.
    ``budgets`` optionally maps checker id -> candidate cap (clamped to
    ``HARD_CAPS``).  One checker failing never aborts the others;
    cancellation always propagates.  Findings are deduped by
    (type, method, path, param) and sorted by severity, then confidence.
    """
    target_url = normalize_url(target_url)
    ctx = dict(context or {})

    def _pick(name, explicit):
        return explicit if explicit is not None else ctx.get(name)

    vectors = _pick("vectors", vectors) or []
    candidate_urls = _pick("candidate_urls", candidate_urls) or []
    race_candidates = _pick("race_candidates", race_candidates)
    cache_urls = _pick("cache_urls", cache_urls)
    password_reset_urls = _pick("password_reset_urls", password_reset_urls)
    oauth_urls = _pick("oauth_urls", oauth_urls)
    graphql_endpoints = _pick("graphql_endpoints", graphql_endpoints)
    websocket_urls = _pick("websocket_urls", websocket_urls)
    observed_tokens = _pick("observed_tokens", observed_tokens)
    second_order_vectors = _pick("second_order_vectors", second_order_vectors)
    observation_urls = _pick("observation_urls", observation_urls)
    unauth_session = _pick("unauth_session", unauth_session)
    secondary_session = _pick("secondary_session", secondary_session)
    budgets = budgets or ctx.get("budgets") or {}
    selected = [c for c in CHECKS if checks is None or c in checks]

    print_info("Running bounded critical-surface checks (%s) on: %s"
               % (", ".join(selected), target_url))
    findings = []

    with managed_session(session, timeout=timeout, proxy_url=proxy,
                         cancel_event=cancel_event) as sess:
        def _run(check_id, fn):
            if check_id not in selected:
                return
            _check_cancelled(cancel_event)
            try:
                findings.extend(fn(budgets.get(check_id)) or [])
            except ScanCancelled:
                raise
            except Exception:
                # A single checker must never abort the whole pass; its
                # absence of findings is the honest result for that class.
                print_warning("Critical check '%s' errored and was skipped." % check_id)

        _run("race_condition", lambda b: check_race_condition(
            sess, target_url, candidates=race_candidates, vectors=vectors,
            budget=b, cancel_event=cancel_event))
        _run("cache_poisoning", lambda b: check_cache_poisoning(
            sess, target_url, urls=cache_urls, budget=b, cancel_event=cancel_event))
        _run("password_reset_poisoning", lambda b: check_password_reset_poisoning(
            sess, target_url, urls=password_reset_urls,
            candidate_urls=candidate_urls, budget=b, cancel_event=cancel_event))
        _run("oauth_flow", lambda b: check_oauth_flow(
            sess, target_url, urls=oauth_urls, candidate_urls=candidate_urls,
            budget=b, cancel_event=cancel_event))
        _run("graphql_mutation_authz", lambda b: check_graphql_mutation_authz(
            sess, target_url, endpoints=graphql_endpoints,
            candidate_urls=candidate_urls, unauth_session=unauth_session,
            secondary_session=secondary_session, budget=b,
            cancel_event=cancel_event))
        _run("websocket_authz", lambda b: check_websocket_authz(
            sess, target_url, urls=websocket_urls,
            candidate_urls=candidate_urls, budget=b, cancel_event=cancel_event))

        def _jwt(budget):
            tokens = list(observed_tokens or [])
            tokens.extend(extract_bearer_or_jwt_tokens(
                getattr(sess, "default_headers", None),
                sess.get_cookies() if hasattr(sess, "get_cookies") else None))
            return check_jwt_weak_secret(tokens, target_url=target_url,
                                         budget=budget, cancel_event=cancel_event)

        _run("jwt_weak_secret", _jwt)
        _run("second_order_injection", lambda b: check_second_order_injection(
            sess, target_url,
            vectors=second_order_vectors if second_order_vectors is not None else vectors,
            observation_urls=observation_urls, candidate_urls=candidate_urls,
            budget=b, cancel_event=cancel_event))

    deduped = []
    seen = set()
    for finding in findings:
        key = (finding.get("type"), finding.get("method"),
               urlparse(finding.get("url") or "").path, finding.get("param"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    deduped.sort(key=lambda f: (_SEV_RANK.get(f.get("severity"), 4),
                                _CONF_RANK.get(f.get("confidence"), 2),
                                f.get("type") or ""))
    if deduped:
        for finding in deduped:
            fn = print_danger if finding["severity"] in ("CRITICAL", "HIGH") else print_warning
            fn("[%s/%s] %s @ %s" % (finding["severity"], finding["confidence"],
                                     finding["name"], finding["url"]))
    else:
        print_success("Critical-surface checks complete: no issues flagged.")
    return deduped
