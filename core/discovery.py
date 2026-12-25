"""
Aggressive Attack-Surface Discovery & Authenticated Deep Crawl (Pure Stdlib).

This module is the shared discovery layer for Web-Sentinel.  It normalises,
deduplicates and scores candidate attack vectors harvested from every source
the scanner understands:

- ``crawl``       plain BFS crawler links / forms
- ``js``          JS bundles, lazy SPA chunks, inline scripts
- ``sourcemap``   ``.js.map`` ``sourcesContent`` + page-route source paths
- ``openapi``     OpenAPI 3.x / Swagger 2.0 documents (raw or pre-parsed)
- ``graphql``     GraphQL introspection schemas / audit info
- ``har``         imported HAR 1.2 browser traffic
- ``burp``        imported Burp Suite XML traffic
- ``auth-crawl``  authenticated deep crawl per auth profile (primary/secondary)
- ``spa``         headless SPA intercepted XHR/Fetch traffic

Everything here is strictly **authorized, non-destructive and bounded**:
only GET requests are ever issued by the crawler, destructive-looking paths
(logout/delete/...) are never fetched, fetching stays same-scope, and every
budget (pages, scripts, probes, refreshes, harvested items) is capped.

The output shape is deliberately coordinator-friendly: plain dicts/lists that
map directly onto ``ScanContext`` fields, DAST ``api_vectors``, Module 12
candidate/object URLs and the topology graph.  See ``DiscoveryCollector``
``finalize()`` and ``run_authenticated_crawl()``.
"""

import json
import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import parse_qs, quote, unquote, urljoin, urlparse

from core.auth import (
    authenticate_session,
    is_refreshable_profile,
    load_auth_profile,
    profile_seed_urls,
    refresh_session_profile,
)
from core.concurrency import ScanCancelled
from core.http_client import PersistentSession, normalize_url
from core.scope import is_excluded as _scope_is_excluded
from core.ui import print_info, print_success, print_warning

SOURCE_KINDS = (
    "crawl", "js", "sourcemap", "openapi", "graphql",
    "har", "burp", "auth-crawl", "spa",
)

_SOURCE_BONUS = {
    "auth-crawl": 15, "har": 10, "burp": 10, "openapi": 8,
    "graphql": 8, "spa": 7, "sourcemap": 6, "js": 4, "crawl": 2,
}

_STATIC_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".css",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".pdf", ".map",
)
_SCRIPT_EXTS = (".js", ".mjs")

# Paths that must never be fetched by an automated crawl: following them can
# destroy the very session/state the operator authorised us to audit.
_DESTRUCTIVE_RE = re.compile(
    r"(?:^|[/_\-.])(?:logout|log-out|signout|sign-out|delete|destroy|remove|"
    r"deactivate|revoke|terminate|purge|wipe|reset-password|password-reset)(?:[/_\-.]|$)",
    re.I,
)
_LOGIN_PATH_RE = re.compile(
    r"(?:^|[/_\-.])(?:login|log-in|signin|sign-in|sign_in|sso|oauth2?/authorize|"
    r"auth/login|account/login)(?:[/_\-.]|$)",
    re.I,
)
_SENSITIVE_PARAM_RE = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|apikey|authorization|cookie|"
    r"session|csrf|xsrf|private|credential|otp|pin$)",
    re.I,
)
_ID_PARAM_RE = re.compile(
    r"^(?:id|uuid|guid|.*[_-]id|.*Id|.*ID|pk|key|ref|code|slug|username|"
    r"account|user|order|invoice|tenant|org|workspace|document|file)$",
)
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_PLACEHOLDER_RE = re.compile(
    r"\$\{\s*([^}]{1,80})\}|\{\{\s*([^}]{1,80})\}\}|\{([A-Za-z_][A-Za-z0-9_]*)\}|"
    r":([A-Za-z_][A-Za-z0-9_]*)|\[([A-Za-z_][A-Za-z0-9_]*)\]"
)

# Parameter-name weights: id/url/file/cmd-style inputs are where critical
# bugs (BOLA, SSRF, LFI, RCE, open redirect) actually live.
_PARAM_WEIGHTS = (
    (45, ("cmd", "command", "exec", "shell", "template", "include")),
    (40, ("file", "filename", "filepath", "path", "dir", "folder", "download",
          "upload", "document", "attachment", "avatar", "image")),
    (38, ("url", "uri", "redirect", "redirect_url", "return", "returnurl",
          "next", "dest", "target", "callback", "webhook", "proxy", "host",
          "domain", "endpoint", "fetch", "src", "link")),
    (36, ("id", "uuid", "guid", "pk", "userid", "user_id", "accountid",
          "account_id", "orderid", "order_id", "tenantid", "tenant_id",
          "orgid", "workspaceid", "invoiceid", "paymentid", "documentid",
          "fileid", "customerid", "memberid")),
    (30, ("token", "auth", "api_key", "apikey", "key", "secret", "password",
          "role", "isadmin", "is_admin", "admin", "permission", "owner",
          "email", "username", "user", "account")),
    (22, ("json", "data", "xml", "body", "content", "query", "graphql",
          "filter", "sort", "order", "search", "q", "keyword", "name",
          "title", "type", "format", "view", "page", "doc")),
)
_PARAM_WEIGHT_MAP = {}
for _w, _names in _PARAM_WEIGHTS:
    for _n in _names:
        _PARAM_WEIGHT_MAP.setdefault(_n, _w)

_PATH_TOKEN_WEIGHTS = (
    (22, ("admin", "internal", "private", "debug", "actuator", "console")),
    (20, ("export", "import", "backup", "upload", "download", "file", "files")),
    (18, ("auth", "oauth", "token", "session", "password", "login", "account")),
    (16, ("payment", "billing", "invoice", "order", "orders", "tenant",
          "workspace", "organization", "org", "user", "users", "customer")),
    (12, ("api", "graphql", "rest", "rpc", "webhook", "config", "settings",
          "profile", "dashboard", "manage", "management")),
)


def _clean_text(value, limit=400):
    return str(value or "").strip()[:limit]


def _placeholder_name(expr):
    """``user.id`` / ``orderId`` / ``props.tenant_id`` -> usable param name."""
    expr = _clean_text(expr, 80)
    expr = re.split(r"[?:|&+\-*/\s()\[\]]", expr)[0]
    parts = [p for p in re.split(r"[.\-]", expr) if p]
    name = parts[-1] if parts else "id"
    name = re.sub(r"[^A-Za-z0-9_]", "", name)
    if not name or name.isdigit():
        return "id"
    return name[:64]


def _is_id_like_segment(seg):
    seg = unquote(str(seg or ""))
    if not seg:
        return False
    if seg.isdigit():
        return True
    if _UUID_RE.match(seg):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{16,64}", seg):
        return True
    if re.fullmatch(r"[A-Za-z0-9_\-]{20,}", seg) and any(c.isdigit() for c in seg):
        return True
    return False


def _split_url(raw, base_url=None):
    """Resolve + sanitise a raw route into (concrete_url, template_url, path_params)."""
    text = _clean_text(raw, 1200)
    if not text:
        return "", "", []
    text = text.replace("\\/", "/").replace("\\u002f", "/").replace("\\u002F", "/")
    text = text.strip(" \t\r\n\"'`<>),;")
    if not text or text.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "blob:")):
        return "", "", []
    if text.startswith("//"):
        scheme = urlparse(base_url or "").scheme or "https"
        text = scheme + ":" + text

    path_params = []

    def _concrete_sub(m):
        expr = next((g for g in m.groups() if g is not None), "id")
        name = _placeholder_name(expr)
        return "\x00%s\x00" % name

    marked = _PLACEHOLDER_RE.sub(_concrete_sub, text)
    joined = urljoin(base_url or "", marked) if base_url else marked
    parsed = urlparse(joined)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return "", "", []

    host = parsed.hostname.lower()
    port = parsed.port
    netloc = host
    if port and not ((parsed.scheme == "http" and port == 80)
                     or (parsed.scheme == "https" and port == 443)):
        netloc = "%s:%d" % (host, port)

    raw_segments = [s for s in (parsed.path or "/").split("/") if s not in ("", ".")]
    segments = []
    for seg in raw_segments:
        if seg == "..":
            if segments:
                segments.pop()
            continue
        segments.append(seg)
    # A leading template placeholder that names the origin/base itself
    # (``${this.hostServer}/rest/...``, ``${baseUrl}/api/...``) is not a
    # path parameter: drop it instead of fabricating a ``/1/...`` route
    # whose sample ID then poisons object-ID seeding downstream.
    _BASE_VAR_RE = re.compile(
        r"(?i)^(host|hostname|hostserver|server|origin|base|baseurl|base_url|"
        r"api|apiurl|api_url|apibase|root|rooturl|domain|url|endpoint|env)$")
    if segments and "\x00" in segments[0]:
        _first = segments[0].strip("\x00")
        if _BASE_VAR_RE.match(_first):
            segments = segments[1:]
    concrete_segments = []
    template_segments = []
    for seg in segments:
        if "\x00" in seg:
            name = seg.strip("\x00")
            if name not in path_params:
                path_params.append(name)
            concrete_segments.append("1")
            template_segments.append("{%s}" % name)
        elif _is_id_like_segment(seg):
            concrete_segments.append(seg)
            template_segments.append("{id}")
            if "id" not in path_params:
                path_params.append("id")
        else:
            concrete_segments.append(seg)
            template_segments.append(seg)
    concrete_path = "/" + "/".join(concrete_segments) if concrete_segments else "/"
    template_path = "/" + "/".join(template_segments) if template_segments else "/"

    query_pairs = []
    if parsed.query:
        for key, vals in parse_qs(parsed.query, keep_blank_values=True).items():
            if not key:
                continue
            val = vals[0] if vals else ""
            if "\x00" in val:
                # Query placeholder: the query key itself is the parameter.
                val = "1"
            elif _SENSITIVE_PARAM_RE.search(key):
                val = "1"
            query_pairs.append((key, val[:200]))
    query_pairs.sort(key=lambda kv: kv[0].lower())
    query = "&".join(
        "%s=%s" % (quote(k, safe=""), quote(v, safe="")) for k, v in query_pairs
    )
    origin = "%s://%s" % (parsed.scheme.lower(), netloc)
    concrete = origin + concrete_path + (("?" + query) if query else "")
    template = origin + template_path + (
        ("?" + "&".join("%s={%s}" % (k, k) for k, _ in query_pairs)) if query_pairs else ""
    )
    return concrete, template, path_params


def normalize_discovery_url(url, base_url=None):
    """Normalise a route/URL for dedupe: placeholders -> ``1``, sorted query,
    default ports/fragments dropped, sensitive query values masked."""
    return _split_url(url, base_url)[0]


def template_url(url, base_url=None):
    """Template form of a URL: id-like/placeholder segments -> ``{name}``."""
    return _split_url(url, base_url)[1]


def is_login_url(url):
    return bool(_LOGIN_PATH_RE.search(urlparse(str(url or "")).path or ""))


def is_destructive_url(url):
    return bool(_DESTRUCTIVE_RE.search(urlparse(str(url or "")).path or ""))


def score_discovery_vector(method="GET", url="", param="", kind="",
                           auth_only=False, owner="", source=""):
    """Score a candidate vector 0-100; returns ``(score, reasons)``.

    High scores concentrate the bounded DAST/Module-12 budget on
    api/admin/auth surfaces and id/url/file/cmd-style inputs.
    """
    score = 5
    reasons = []
    method = str(method or "GET").upper()
    path = (urlparse(str(url or "")).path or "").lower()
    tokens = set(re.split(r"[^a-z0-9]+", path))
    for weight, names in _PATH_TOKEN_WEIGHTS:
        hit = [n for n in names if n in tokens]
        if hit:
            score += weight
            reasons.append("path:" + hit[0])
            break
    if re.search(r"/v\d+(?:/|$)", path):
        score += 10
        reasons.append("versioned-api")
    if "{" in str(url or "") or _is_id_like_segment(path.rstrip("/").rsplit("/", 1)[-1]):
        score += 10
        reasons.append("object-id-in-path")
    pname = str(param or "")
    if pname:
        weight = _PARAM_WEIGHT_MAP.get(pname.lower())
        if weight is None and _ID_PARAM_RE.match(pname):
            weight = 34
        if weight is None and re.search(r"(url|file|path|id|token|redirect)", pname, re.I):
            weight = 28
        if weight:
            score += weight
            reasons.append("param:" + pname)
        else:
            score += 8
            reasons.append("param")
    kind = str(kind or "").lower()
    if kind in ("json", "graphql", "multipart"):
        score += 10
        reasons.append(kind + "-input")
    elif kind == "path":
        score += 10
        reasons.append("path-param")
    if method in ("POST", "PUT", "PATCH"):
        score += 10
        reasons.append("write-method")
    elif method == "DELETE":
        score += 14
        reasons.append("delete-method")
    if auth_only:
        score += 12
        reasons.append("auth-only")
    if owner == "primary":
        score += 8
        reasons.append("primary-owned")
    bonus = _SOURCE_BONUS.get(str(source or "").lower(), 0)
    if bonus:
        score += bonus
        reasons.append("source:" + str(source).lower())
    return min(100, score), reasons


def extract_object_ids_from_url(url, owner="", source=""):
    """Harvest object IDs from a URL's path segments and query values."""
    out = []
    parsed = urlparse(str(url or ""))
    segments = [s for s in (parsed.path or "").split("/") if s]
    for idx, seg in enumerate(segments):
        if _is_id_like_segment(seg):
            resource = segments[idx - 1] if idx > 0 else ""
            out.append({
                "value": unquote(seg)[:128], "param": "id", "location": "path",
                "resource": resource, "url": str(url), "owner": owner,
                "source": source,
            })
    for key, vals in parse_qs(parsed.query, keep_blank_values=True).items():
        if _SENSITIVE_PARAM_RE.search(key):
            continue
        for val in vals[:3]:
            if val and (_ID_PARAM_RE.match(key) or _is_id_like_segment(val)):
                out.append({
                    "value": val[:128], "param": key, "location": "query",
                    "resource": segments[-1] if segments else "",
                    "url": str(url), "owner": owner, "source": source,
                })
    return out


def harvest_object_ids(obj, url="", owner="", source="", max_items=200):
    """Bounded walk of a JSON value harvesting id-like fields.

    Sensitive keys (token/password/secret/...) are never harvested.
    Returns ``[{value, param, location:"json", resource, url, owner, source}]``.
    """
    out = []
    seen = set()
    queue = deque([(obj, "", 0)])
    visited = 0
    while queue and len(out) < max_items and visited < 4000:
        node, resource, depth = queue.popleft()
        visited += 1
        if depth > 6:
            continue
        if isinstance(node, dict):
            for key, val in list(node.items())[:80]:
                k = str(key)
                if _SENSITIVE_PARAM_RE.search(k):
                    continue
                if isinstance(val, (str, int)) and not isinstance(val, bool):
                    sval = str(val).strip()
                    if sval and len(sval) <= 128 and _ID_PARAM_RE.match(k):
                        dedupe = (k, sval, url)
                        if dedupe not in seen:
                            seen.add(dedupe)
                            out.append({
                                "value": sval, "param": k, "location": "json",
                                "resource": resource, "url": url, "owner": owner,
                                "source": source,
                            })
                elif isinstance(val, (dict, list)):
                    queue.append((val, k, depth + 1))
        elif isinstance(node, list):
            for item in node[:60]:
                if isinstance(item, (dict, list)):
                    queue.append((item, resource, depth + 1))
    return out[:max_items]


def _json_param_names(obj, max_items=120):
    """All JSON object keys (bounded, sensitive keys excluded from params)."""
    names = []
    seen = set()
    queue = deque([(obj, 0)])
    visited = 0
    while queue and len(names) < max_items and visited < 3000:
        node, depth = queue.popleft()
        visited += 1
        if depth > 6:
            continue
        if isinstance(node, dict):
            for key, val in list(node.items())[:80]:
                k = str(key)
                if k and k not in seen and not _SENSITIVE_PARAM_RE.search(k):
                    seen.add(k)
                    names.append(k)
                if isinstance(val, (dict, list)):
                    queue.append((val, depth + 1))
        elif isinstance(node, list):
            for item in node[:40]:
                if isinstance(item, (dict, list)):
                    queue.append((item, depth + 1))
    return names


class DiscoveryCollector:
    """Normalising, deduplicating, scoring sink for discovery vectors.

    ``base_url`` anchors relative routes and same-scope checks.  A URL is in
    scope when it is http(s), its host is the target host (or a subdomain
    when ``allow_subdomains``), it is not in ``exclude`` and the optional
    ``scope_policy`` (``core.scope.ScopePolicy``) allows it.
    """

    def __init__(self, base_url="", target_domain=None, exclude=None,
                 scope_policy=None, allow_subdomains=True, max_vectors=800):
        self.base_url = normalize_url(base_url) if base_url else ""
        parsed = urlparse(self.base_url)
        # target_domain="*" disables the host restriction (operator-supplied
        # traffic bundles may span hosts; scope filtering happens at ingest).
        self.target_domain = "" if target_domain == "*" else \
            (target_domain or parsed.hostname or "").lower()
        self.exclude = list(exclude or [])
        self.scope_policy = scope_policy
        self.allow_subdomains = bool(allow_subdomains)
        self.max_vectors = max(10, int(max_vectors or 800))
        self._vectors = {}
        self._endpoints = {}
        self._forms = {}
        self._params = {}
        self._object_ids = {}
        self._rejected = []
        self._rejected_seen = set()
        self._source_stats = {}
        self.coverage_notes = []

    # -- scope ---------------------------------------------------------
    def allows(self, url):
        parsed = urlparse(str(url or ""))
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return False
        host = parsed.hostname.lower()
        if self.target_domain:
            if host != self.target_domain:
                if not (self.allow_subdomains
                        and host.endswith("." + self.target_domain)):
                    return False
        if self.exclude and _scope_is_excluded(url, self.exclude):
            return False
        if self.scope_policy is not None and getattr(self.scope_policy, "active", False):
            if not self.scope_policy.allows_url(url, extra_exclude=self.exclude):
                return False
        return True

    def _reject(self, url, source):
        key = (str(url)[:300], source)
        if key not in self._rejected_seen and len(self._rejected) < 100:
            self._rejected_seen.add(key)
            self._rejected.append({"url": str(url)[:300], "source": source,
                                    "reason": "out-of-scope"})

    def _stat(self, source, field, key=None):
        # Per-source *contribution* stats: a source that re-discovers an
        # already-known vector still counts (deduped by key per source),
        # so merge statistics show every source that found the surface.
        bucket = self._source_stats.setdefault(
            source or "crawl",
            {"vectors": set(), "endpoints": set(), "params": set(),
             "object_ids": set(), "forms": set()},
        )
        bucket[field].add(key if key is not None else object())

    # -- ingestion -----------------------------------------------------
    def add_param(self, name, source="crawl"):
        name = _clean_text(name, 80)
        if not name or _SENSITIVE_PARAM_RE.search(name):
            return
        self._stat(source, "params", name)
        if name not in self._params:
            self._params[name] = {"name": name, "sources": [source]}
        elif source not in self._params[name]["sources"]:
            self._params[name]["sources"].append(source)

    def add_object_id(self, entry, source=None):
        if not isinstance(entry, dict) or not entry.get("value"):
            return
        src = source or entry.get("source") or "crawl"
        key = (str(entry.get("param") or "id"), str(entry["value"]),
               str(entry.get("owner") or ""), str(entry.get("url") or ""))
        self._stat(src, "object_ids", key)
        if key in self._object_ids:
            return
        record = {
            "value": str(entry["value"])[:128],
            "param": str(entry.get("param") or "id"),
            "location": str(entry.get("location") or ""),
            "resource": str(entry.get("resource") or ""),
            "url": str(entry.get("url") or ""),
            "owner": str(entry.get("owner") or ""),
            "source": src,
        }
        self._object_ids[key] = record

    def add_form(self, form, source="crawl", auth_only=False, owner=""):
        if not isinstance(form, dict):
            return None
        action = form.get("action") or form.get("url") or ""
        method = str(form.get("method") or "GET").upper()
        inputs = []
        for inp in (form.get("inputs") or [])[:40]:
            if isinstance(inp, dict) and inp.get("name"):
                entry = {"name": str(inp["name"]),
                         "type": str(inp.get("type") or "text")}
                if inp.get("value") not in (None, "") \
                        and not _SENSITIVE_PARAM_RE.search(entry["name"]):
                    entry["value"] = str(inp["value"])[:200]
                inputs.append(entry)
            elif isinstance(inp, str) and inp:
                inputs.append({"name": inp, "type": "text"})
        concrete, template, _ = _split_url(action, self.base_url)
        if not concrete or not self.allows(concrete):
            if action:
                self._reject(action, source)
            return None
        key = (method, template, tuple(sorted(i["name"] for i in inputs)))
        self._stat(source, "forms", key)
        if key not in self._forms:
            self._forms[key] = {
                "action": concrete, "method": method,
                "enctype": str(form.get("enctype") or ""),
                "inputs": inputs, "sources": [source],
                "auth_only": bool(auth_only), "owner": owner,
            }
        else:
            existing = self._forms[key]
            if source not in existing["sources"]:
                existing["sources"].append(source)
            existing["auth_only"] = existing["auth_only"] or bool(auth_only)
            if owner == "primary":
                existing["owner"] = "primary"
        self.add_url(concrete, source=source, method=method,
                     auth_only=auth_only, owner=owner)
        for inp in inputs:
            kind = "multipart" if inp["type"] == "file" else "form"
            self.add_vector({
                "method": method, "url": concrete, "param": inp["name"],
                "kind": kind, "sibling_fields": {
                    i["name"]: i.get("value", "test") for i in inputs
                },
            }, source=source, auth_only=auth_only, owner=owner)
            if inp.get("value") and _ID_PARAM_RE.match(inp["name"]):
                self.add_object_id({
                    "value": inp["value"], "param": inp["name"],
                    "location": "form", "url": concrete, "owner": owner,
                }, source=source)
        return self._forms[key]

    def add_url(self, url, source="crawl", method="GET", auth_only=False,
                owner="", params=None, url_template=None):
        concrete, template, path_params = _split_url(url, self.base_url)
        if url_template:
            _c, tpl, tpl_params = _split_url(url_template, self.base_url)
            if tpl:
                template, path_params = tpl, tpl_params
        if not concrete:
            return None
        if not self.allows(concrete):
            self._reject(concrete, source)
            return None
        method = str(method or "GET").upper()
        query_names = tuple(sorted(parse_qs(urlparse(concrete).query).keys()))
        key = (method, template.split("?", 1)[0], query_names)
        score, reasons = score_discovery_vector(
            method, template, "", "route", auth_only, owner, source)
        self._stat(source, "endpoints", key)
        if key not in self._endpoints:
            self._endpoints[key] = {
                "method": method, "url": concrete, "url_template": template,
                "sources": [source], "auth_only": bool(auth_only),
                "owner": owner, "score": score, "reasons": reasons,
                "auth_only_evidence": "",
            }
        else:
            ep = self._endpoints[key]
            if source not in ep["sources"]:
                ep["sources"].append(source)
            ep["auth_only"] = ep["auth_only"] or bool(auth_only)
            if owner == "primary":
                ep["owner"] = "primary"
            elif owner and not ep["owner"]:
                ep["owner"] = owner
            if score > ep["score"]:
                ep["score"], ep["reasons"] = score, reasons
        tpl_segments = [seg for seg in urlparse(template).path.split("/") if seg]
        for oid in extract_object_ids_from_url(concrete, owner=owner, source=source):
            # Placeholder samples (/users/1 for /users/{userId}) are not
            # real object IDs and must not pollute BOLA harvesting.
            if oid["location"] == "path" and oid["value"] == "1" and any(
                    seg.startswith("{") for seg in tpl_segments):
                continue
            self.add_object_id(oid, source=source)
        for pname in path_params:
            self.add_vector({
                "method": method, "url": concrete, "url_template": template,
                "param": pname, "kind": "path",
            }, source=source, auth_only=auth_only, owner=owner)
        for pname in query_names:
            self.add_vector({
                "method": method, "url": concrete, "url_template": template,
                "param": pname, "kind": "query",
            }, source=source, auth_only=auth_only, owner=owner)
        for pname in (params or []):
            self.add_param(pname, source=source)
        return self._endpoints[key]

    def add_vector(self, vector, source="crawl", auth_only=False, owner=""):
        if not isinstance(vector, dict):
            return None
        raw_url = vector.get("url") or vector.get("action") or ""
        method = str(vector.get("method") or "GET").upper()
        param = _clean_text(vector.get("param") or vector.get("name") or "", 80)
        kind = str(vector.get("kind") or vector.get("content_type") or "query").lower()
        if kind == "form" and method == "GET":
            kind = "query"
        concrete, template, _ = _split_url(
            vector.get("url_template") or raw_url, self.base_url)
        concrete_sample, _, _ = _split_url(raw_url, self.base_url)
        if concrete_sample:
            concrete = concrete_sample
        if not concrete:
            return None
        if not self.allows(concrete):
            self._reject(concrete, source)
            return None
        if not param:
            return self.add_url(concrete, source=source, method=method,
                                auth_only=auth_only, owner=owner)
        auth_only = bool(auth_only or vector.get("auth_only"))
        owner = owner or str(vector.get("owner") or "")
        query_names = tuple(sorted(parse_qs(urlparse(concrete).query).keys()))
        key = (method, template.split("?", 1)[0], query_names, param, kind)
        score, reasons = score_discovery_vector(
            method, template, param, kind, auth_only, owner, source)
        self._stat(source, "vectors", key)
        if key not in self._vectors:
            if len(self._vectors) >= self.max_vectors:
                return None
            siblings = vector.get("sibling_fields") or vector.get("json_template") or {}
            self._vectors[key] = {
                "method": method, "url": concrete, "url_template": template,
                "param": param, "kind": kind,
                "content_type": {"query": "form"}.get(kind, kind),
                "sibling_fields": dict(siblings) if isinstance(siblings, dict) else {},
                "sources": [source], "source": source,
                "auth_only": auth_only, "owner": owner,
                "score": score, "reasons": reasons,
            }
        else:
            vec = self._vectors[key]
            if source not in vec["sources"]:
                vec["sources"].append(source)
            vec["auth_only"] = vec["auth_only"] or auth_only
            if owner == "primary":
                vec["owner"] = "primary"
            elif owner and not vec["owner"]:
                vec["owner"] = owner
            if score > vec["score"]:
                vec["score"], vec["reasons"] = score, reasons
            if not vec["sibling_fields"] and isinstance(
                    vector.get("sibling_fields") or vector.get("json_template"), dict):
                vec["sibling_fields"] = dict(
                    vector.get("sibling_fields") or vector.get("json_template"))
        self.add_param(param, source=source)
        # Endpoint record without recursing into param vectors again.
        ep_key = (method, template.split("?", 1)[0], query_names)
        if ep_key not in self._endpoints:
            ep_score, ep_reasons = score_discovery_vector(
                method, template, "", "route", auth_only, owner, source)
            self._endpoints[ep_key] = {
                "method": method, "url": concrete, "url_template": template,
                "sources": [source], "auth_only": auth_only, "owner": owner,
                "score": ep_score, "reasons": ep_reasons,
                "auth_only_evidence": "",
            }
            self._stat(source, "endpoints", ep_key)
        return self._vectors[key]

    def mark_auth_only(self, url, method="GET", evidence=""):
        concrete, template, _ = _split_url(url, self.base_url)
        if not concrete:
            return
        for ep in self._endpoints.values():
            if ep["url"] == concrete and ep["method"] == str(method).upper():
                ep["auth_only"] = True
                if evidence:
                    ep["auth_only_evidence"] = evidence
        for vec in self._vectors.values():
            if vec["url"] == concrete:
                vec["auth_only"] = True
                vec["score"] = min(100, vec["score"] + 12)
                if "auth-only" not in vec["reasons"]:
                    vec["reasons"].append("auth-only")

    # -- output --------------------------------------------------------
    def finalize(self):
        vectors = sorted(
            self._vectors.values(),
            key=lambda v: (-v["score"], v["method"], v["url_template"], v["param"]),
        )
        endpoints = sorted(
            self._endpoints.values(),
            key=lambda e: (-e["score"], e["method"], e["url_template"]),
        )
        object_ids = sorted(
            self._object_ids.values(),
            key=lambda o: (0 if o["owner"] == "primary" else 1,
                           o["param"], o["value"]),
        )
        api_vectors = []
        for vec in vectors:
            if vec["kind"] == "graphql":
                continue
            api_vectors.append({
                "method": vec["method"], "url": vec["url"],
                "url_template": vec["url_template"], "param": vec["param"],
                "kind": vec["kind"], "content_type": vec["content_type"],
                "sibling_fields": dict(vec["sibling_fields"]),
                "json_template": dict(vec["sibling_fields"]),
                "source": vec["sources"][0] if vec["sources"] else "",
                "sources": list(vec["sources"]),
                "auth_only": vec["auth_only"], "owner": vec["owner"],
                "score": vec["score"], "reasons": list(vec["reasons"]),
            })
        templates = {}
        for ep in endpoints:
            if "{" in ep["url_template"].split("?", 1)[0]:
                tpl = ep["url_template"].split("?", 1)[0]
                if tpl not in templates:
                    templates[tpl] = {
                        "template": tpl,
                        "sample_url": ep["url"].split("?", 1)[0],
                        "path_params": re.findall(r"\{([^}]+)\}", tpl),
                        "auth_only": ep["auth_only"], "owner": ep["owner"],
                        "score": ep["score"],
                    }
        primary_ids = [o for o in object_ids if o["owner"] == "primary"]
        stats = {
            "by_source": {
                src: {field: len(keys) for field, keys in bucket.items()}
                for src, bucket in sorted(self._source_stats.items())
            },
            "total_vectors": len(vectors),
            "total_endpoints": len(endpoints),
            "total_params": len(self._params),
            "total_forms": len(self._forms),
            "total_object_ids": len(object_ids),
            "auth_only_endpoints": len({e["url"] for e in endpoints
                                        if e["auth_only"]}),
            "rejected_out_of_scope": len(self._rejected),
        }
        return {
            "vectors": vectors,
            "api_vectors": api_vectors,
            "graphql_vectors": [v for v in vectors if v["kind"] == "graphql"],
            "endpoints": list(dict.fromkeys(e["url"] for e in endpoints)),
            "endpoint_records": endpoints,
            "api_endpoints": ["%s %s" % (e["method"], e["url"]) for e in endpoints],
            "parameterized_endpoints": [
                e["url"] for e in endpoints if urlparse(e["url"]).query
            ],
            "parameters": sorted(self._params),
            "parameter_records": sorted(
                self._params.values(), key=lambda p: p["name"]),
            "forms": sorted(self._forms.values(),
                            key=lambda f: (f["method"], f["action"])),
            "resource_templates": sorted(
                templates.values(), key=lambda t: -t["score"]),
            "object_ids": object_ids,
            "primary_object_ids": primary_ids,
            "primary_object_urls": sorted({
                o["url"] for o in primary_ids if o["url"]
            }),
            "auth_only_endpoints": [e for e in endpoints if e["auth_only"]],
            "rejected_out_of_scope": list(self._rejected),
            "discovery_stats": stats,
            "coverage_notes": list(self.coverage_notes),
        }


# ---------------------------------------------------------------------------
# Text / JS route extraction
# ---------------------------------------------------------------------------

_ROUTE_LITERAL_RE = re.compile(
    r"""["'`]((?:https?://[A-Za-z0-9.\-]+(?::\d+)?)?/[A-Za-z0-9_\-./~%${}:@\[\]=&?+,;]{1,220})["'`]"""
)
_TEMPLATE_LITERAL_RE = re.compile(r"`([^`\n]{2,300})`")
_CONCAT_ROUTE_RE = re.compile(
    r"""["'](/[A-Za-z0-9_\-./~%=?&]{1,160})["']\s*\+\s*([A-Za-z_$][\w$.]{0,60})"""
    r"""(?:\s*\+\s*["'](/[A-Za-z0-9_\-./~%=?&]{0,120})["'])?"""
)
_CALL_RE = re.compile(
    r"""\b(?:fetch|axios(?:\.(get|post|put|patch|delete|head|options))?|"""
    r"""\$\.(?:ajax|get|post|getJSON)|http\.(get|post|put|patch|delete)|"""
    r"""client\.(get|post|put|patch|delete)|api\.(get|post|put|patch|delete))\s*\("""
    r"""|\.open\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE)["']\s*,\s*""",
    re.I,
)
_METHOD_IN_WINDOW_RE = re.compile(
    r"""(?:method|type)\s*:\s*["'](GET|POST|PUT|PATCH|DELETE)["']""", re.I)
_OBJECT_KEYS_RE = re.compile(
    r"""(?:body|data|params|query|payload|variables)\s*:\s*"""
    r"""(?:JSON\.stringify\s*\(\s*)?\{([^{}]{0,600})\}""", re.I | re.S)
_JSON_STRINGIFY_RE = re.compile(r"""JSON\.stringify\s*\(\s*\{([^{}]{0,600})\}""", re.S)
_KEY_RE = re.compile(r"""(?:^|[,{]\s*)["']?([A-Za-z_$][A-Za-z0-9_$]{0,63})["']?\s*:""")
_SHORTHAND_KEY_RE = re.compile(r"""(?:^|[,{]\s*)([A-Za-z_$][A-Za-z0-9_$]{0,63})\s*(?=[,}])""")
_GQL_OP_RE = re.compile(
    r"""\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)?\s*"""
    r"""(?:\(([^)]{0,300})\))?\s*\{""")
_GQL_VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_!$$\]]*)")
_MIME_OR_NOISE = (
    "/json", "/xml", "/html", "/plain", "/javascript", "/octet-stream",
    "/x-www-form-urlencoded", "/form-data", "/css", "/png", "/svg+xml",
)


def _route_is_noise(path):
    if "?" in str(path or "") and "=" in str(path).split("?", 1)[1]:
        return False  # parameterised route, however short the path
    low = (path or "").lower().split("?", 1)[0]
    if low in _MIME_OR_NOISE or low.startswith("//"):
        return True
    if low.endswith(_STATIC_EXTS) or low.endswith(_SCRIPT_EXTS):
        return True
    if re.fullmatch(r"/[a-z0-9_\-]{1,24}", low) and not any(
            tok in low for tok in ("api", "auth", "admin", "user", "order",
                                   "graphql", "upload", "token", "login",
                                   "account", "dashboard", "profile", "billing")):
        return True
    return False


def _keys_from_object_literal(body):
    keys = []
    for m in _KEY_RE.finditer(body or ""):
        if m.group(1) not in keys:
            keys.append(m.group(1))
    for m in _SHORTHAND_KEY_RE.finditer(body or ""):
        if m.group(1) not in keys:
            keys.append(m.group(1))
    return keys[:30]


def extract_text_routes(text, base_url, target_domain="", source="js",
                        max_routes=250):
    """Extract route/param vectors from JS/HTML/text (bounded, same-scope).

    Understands quoted routes, template literals (``/api/users/${userId}``),
    string concatenation (``"/api/users/" + userId``), fetch/axios/ajax/XHR
    call sites with method + body/params keys, router ``path:`` definitions
    and GraphQL operation variable declarations.  Returns vector dicts
    (``method/url/url_template/param/kind/source/score/reasons``); routes
    without an input carry ``param=""``, ``kind="route"``.
    """
    if not text:
        return []
    body = str(text)[:2 * 1024 * 1024].replace("\\/", "/")
    collector = DiscoveryCollector(
        base_url, target_domain=target_domain or None, max_vectors=max_routes * 3)
    route_records = {}

    def _add_route(raw, method="GET", extra_params=None, kind_hint=None):
        concrete, template, _ = _split_url(raw, base_url)
        if not concrete or _route_is_noise(concrete):
            return None
        if not collector.allows(concrete):
            collector._reject(concrete, source)
            return None
        collector.add_url(concrete, source=source, method=method,
                          url_template=template)
        key = (method, template)
        if key not in route_records:
            score, reasons = score_discovery_vector(
                method, template, "", "route", False, "", source)
            route_records[key] = {
                "method": method, "url": concrete, "url_template": template,
                "param": "", "kind": "route", "source": source,
                "sources": [source], "score": score, "reasons": reasons,
                "auth_only": False, "owner": "",
            }
        for pname in (extra_params or []):
            kind = kind_hint or ("query" if method == "GET" else "json")
            collector.add_vector({
                "method": method, "url": concrete, "url_template": template,
                "param": pname, "kind": kind,
            }, source=source)
        return concrete

    # 1. Call sites first: they carry method + body/params keys.
    call_starts = [m.start() for m in _CALL_RE.finditer(body)]
    for idx, m in enumerate(_CALL_RE.finditer(body)):
        window_end = call_starts[idx + 1] if idx + 1 < len(call_starts) else m.start() + 900
        window = body[m.start():min(window_end, m.start() + 900)]
        method = next((g for g in m.groups() if g), None)
        if not method:
            mm = _METHOD_IN_WINDOW_RE.search(window)
            method = mm.group(1) if mm else "GET"
        method = str(method).upper()
        if ".getjson" in m.group(0).lower() or "$.get" in m.group(0).lower():
            method = "GET"
        if "$.post" in m.group(0).lower():
            method = "POST"
        route_m = _ROUTE_LITERAL_RE.search(window[:320])
        tmpl_m = _TEMPLATE_LITERAL_RE.search(window[:320])
        raw = None
        if route_m and (not tmpl_m or route_m.start() <= tmpl_m.start()):
            raw = route_m.group(1)
        elif tmpl_m and "/" in tmpl_m.group(1):
            raw = tmpl_m.group(1)
        if not raw:
            concat_m = _CONCAT_ROUTE_RE.search(window)
            if concat_m:
                raw = (concat_m.group(1) + "{" + _placeholder_name(concat_m.group(2))
                       + "}" + (concat_m.group(3) or ""))
        if not raw:
            continue
        extra = []
        bare_m = re.search(r",\s*\{([^{}]{0,600})\}", window)
        key_blobs = list(_OBJECT_KEYS_RE.finditer(window)) + \
            list(_JSON_STRINGIFY_RE.finditer(window)) + \
            ([bare_m] if bare_m else [])
        for keys_m in key_blobs:
            for k in _keys_from_object_literal(keys_m.group(1)):
                if k not in extra:
                    extra.append(k)
        if "graphql" in raw.lower():
            extra = [k for k in extra if k not in
                     ("query", "variables", "operationName", "extensions")]
        _add_route(raw, method=method, extra_params=extra[:25])

    # 2. Template literals anywhere (router paths, lazy route tables).
    for tmpl in _TEMPLATE_LITERAL_RE.findall(body):
        if "/" not in tmpl or len(tmpl) > 300:
            continue
        candidate = tmpl.strip()
        # Keep only the route-looking suffix/prefix around interpolations.
        start = candidate.find("/")
        if start > 0:
            candidate = candidate[start:]
        if candidate.startswith("/") and not candidate.startswith("//"):
            _add_route(candidate)

    # 3. Concatenated routes: "/api/users/" + userId + "/orders"
    for m in _CONCAT_ROUTE_RE.finditer(body):
        raw = (m.group(1) + "{" + _placeholder_name(m.group(2)) + "}"
               + (m.group(3) or ""))
        _add_route(raw)

    # 4. Plain quoted routes / full URLs.
    for raw in _ROUTE_LITERAL_RE.findall(body):
        _add_route(raw)

    # 5. GraphQL operations embedded in JS (variables are the inputs).
    gql_route = None
    for rec in route_records.values():
        if "graphql" in rec["url"].lower():
            gql_route = rec["url"]
            break
    for m in _GQL_OP_RE.finditer(body):
        op_kind, op_name, var_blob = m.group(1), m.group(2) or "", m.group(3) or ""
        variables = _GQL_VAR_RE.findall(var_blob)
        if not variables and not op_name:
            continue
        target = gql_route or (_split_url("/graphql", base_url)[0]
                               if "graphql" in body.lower() else "")
        if not target or not collector.allows(target):
            continue
        collector.add_url(target, source=source, method="POST")
        for var_name, _var_type in variables[:20]:
            collector.add_vector({
                "method": "POST", "url": target, "param": var_name,
                "kind": "graphql",
                "sibling_fields": {"operation": op_name or op_kind},
            }, source=source)

    finalized = collector.finalize()
    covered = {(v["method"], v["url_template"]) for v in finalized["vectors"]}
    vectors = [r for r in route_records.values()
               if (r["method"], r["url_template"]) not in covered] \
        + finalized["vectors"]
    # Route records duplicate endpoint-only info; drop those already covered
    # by a param vector with the same method+template when budget is tight.
    vectors.sort(key=lambda v: (-v["score"], v["method"], v["url_template"],
                                v.get("param") or ""))
    return vectors[:max_routes]


def extract_sourcemap_discovery(map_obj_or_text, base_url, target_domain="",
                                max_sources=40):
    """Mine a SourceMap (dict or JSON text) for routes/params.

    Scans ``sourcesContent`` with the JS extractor (source ``sourcemap``) and
    derives page routes from Next.js/Nuxt-style ``pages/`` / ``app/`` /
    ``routes/`` source paths (``pages/admin/users/[id].tsx`` ->
    ``/admin/users/{id}``).  Returns a ``finalize()``-shaped dict plus
    ``sources_count`` / ``sample_sources``.
    """
    data = map_obj_or_text
    if isinstance(data, (str, bytes)):
        try:
            data = json.loads(data)
        except Exception:
            data = None
    collector = DiscoveryCollector(base_url, target_domain=target_domain or None)
    if not isinstance(data, dict):
        out = collector.finalize()
        out.update({"sources_count": 0, "sample_sources": []})
        return out
    sources = [str(s) for s in (data.get("sources") or [])[:200]]
    contents = data.get("sourcesContent") or []
    budget = 1024 * 1024
    for idx, src_code in enumerate(list(contents)[:max_sources]):
        if not isinstance(src_code, str) or budget <= 0:
            continue
        budget -= len(src_code)
        for vec in extract_text_routes(src_code, base_url,
                                       target_domain=target_domain,
                                       source="sourcemap", max_routes=80):
            if vec.get("param"):
                collector.add_vector(vec, source="sourcemap")
            else:
                collector.add_url(vec["url"], source="sourcemap",
                                  method=vec.get("method", "GET"))
    for src in sources:
        norm = src.replace("\\", "/")
        m = re.search(r"/(?:pages|app|routes)/(.+?)\.(?:tsx?|jsx?|vue|svelte)$", norm)
        if not m:
            continue
        route = "/" + m.group(1)
        route = re.sub(r"/index$", "", route)
        route = re.sub(r"\[\.\.\.([A-Za-z0-9_]+)\]", r"{\1}", route)
        route = re.sub(r"\[([A-Za-z0-9_]+)\]", r"{\1}", route)
        route = re.sub(r"\([^)]+\)/", "", route)  # Next.js route groups
        if route and route != "/" and not route.startswith("/_"):
            collector.add_url(route, source="sourcemap")
    out = collector.finalize()
    out.update({"sources_count": len(sources), "sample_sources": sources[:10]})
    return out


# ---------------------------------------------------------------------------
# OpenAPI / GraphQL / traffic-bundle adapters
# ---------------------------------------------------------------------------

def _openapi_schema_props(doc, schema, depth=0):
    if not isinstance(schema, dict) or depth > 5:
        return []
    ref = schema.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        node = doc
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict) and part in node:
                node = node[part]
            else:
                return []
        return _openapi_schema_props(doc, node, depth + 1)
    props = []
    for sub in (schema.get("allOf") or []):
        props.extend(_openapi_schema_props(doc, sub, depth + 1))
    for branch_key in ("oneOf", "anyOf"):
        for sub in (schema.get(branch_key) or [])[:3]:
            props.extend(_openapi_schema_props(doc, sub, depth + 1))
    if isinstance(schema.get("properties"), dict):
        for name, sub in list(schema["properties"].items())[:60]:
            props.append((str(name), sub if isinstance(sub, dict) else {}))
    seen = set()
    unique = []
    for name, sub in props:
        if name not in seen:
            seen.add(name)
            unique.append((name, sub))
    return unique


def discovery_from_openapi(spec_or_parsed, base_url, target_domain=""):
    """Normalise an OpenAPI document *or* ``parse_openapi_spec`` output.

    Raw specs: paths/methods, path+query params, JSON/multipart body props,
    declared security -> ``auth_only``.  Pre-parsed dicts (with ``vectors`` /
    ``endpoints`` / ``resource_templates``) are ingested as-is.
    """
    collector = DiscoveryCollector(base_url, target_domain=target_domain or None)
    doc = spec_or_parsed if isinstance(spec_or_parsed, dict) else {}
    if doc.get("vectors") or doc.get("endpoints"):
        for vec in doc.get("vectors") or []:
            collector.add_vector({
                "method": vec.get("method", "GET"), "url": vec.get("url", ""),
                "url_template": vec.get("url_template", ""),
                "param": vec.get("param", ""),
                "kind": vec.get("content_type") or vec.get("kind") or "query",
                "sibling_fields": vec.get("sibling_fields") or {},
            }, source="openapi")
        for ep in doc.get("endpoints") or []:
            parts = str(ep).split(" ", 1)
            if len(parts) == 2:
                collector.add_url(parts[1], source="openapi", method=parts[0])
        for tpl in doc.get("resource_templates") or []:
            if isinstance(tpl, dict) and tpl.get("sample_url"):
                collector.add_url(tpl["sample_url"], source="openapi")
        return collector.finalize()

    api_base = str(base_url or "").rstrip("/")
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        srv = str(servers[0].get("url") or "")
        if srv:
            api_base = urljoin(str(base_url or ""), srv).rstrip("/")
    elif doc.get("basePath"):
        api_base = urljoin(str(base_url or ""), str(doc["basePath"])).rstrip("/")
    global_security = bool(doc.get("security"))
    for raw_path, item in list((doc.get("paths") or {}).items())[:200]:
        if not isinstance(item, dict):
            continue
        path = str(raw_path)
        if not path.startswith("/"):
            path = "/" + path
        url = api_base + path
        inherited = item.get("parameters") or []
        for method, op in item.items():
            m_upper = str(method).upper()
            if m_upper not in ("GET", "POST", "PUT", "PATCH", "DELETE") \
                    or not isinstance(op, dict):
                continue
            auth_only = bool(op.get("security")) or (
                op.get("security") is None and global_security)
            collector.add_url(url, source="openapi", method=m_upper,
                              auth_only=auth_only)
            for param in list(inherited) + list(op.get("parameters") or []):
                if not isinstance(param, dict):
                    continue
                ref = param.get("$ref")
                if isinstance(ref, str) and ref.startswith("#/"):
                    node = doc
                    for part in ref[2:].split("/"):
                        node = node.get(part.replace("~1", "/"), {}) \
                            if isinstance(node, dict) else {}
                    param = node if isinstance(node, dict) else {}
                where = str(param.get("in") or "").lower()
                name = str(param.get("name") or "")
                if not name or where == "header":
                    if name and where == "header":
                        collector.add_param(name, source="openapi")
                    continue
                kind = "path" if where == "path" else "query"
                collector.add_vector({
                    "method": m_upper, "url": url, "param": name, "kind": kind,
                }, source="openapi", auth_only=auth_only)
            req_body = op.get("requestBody") or {}
            content = req_body.get("content") or {} if isinstance(req_body, dict) else {}
            for media, kind in (("application/json", "json"),
                                ("application/problem+json", "json"),
                                ("multipart/form-data", "multipart"),
                                ("application/x-www-form-urlencoded", "form")):
                media_obj = content.get(media)
                if not isinstance(media_obj, dict):
                    continue
                props = _openapi_schema_props(doc, media_obj.get("schema") or {})
                siblings = {name: "test" for name, _ in props}
                for name, _sub in props:
                    collector.add_vector({
                        "method": m_upper, "url": url, "param": name,
                        "kind": kind, "sibling_fields": siblings,
                    }, source="openapi", auth_only=auth_only)
            # Swagger 2.0 body parameter
            for param in list(inherited) + list(op.get("parameters") or []):
                if isinstance(param, dict) and param.get("in") == "body":
                    props = _openapi_schema_props(doc, param.get("schema") or {})
                    siblings = {name: "test" for name, _ in props}
                    for name, _sub in props:
                        collector.add_vector({
                            "method": m_upper, "url": url, "param": name,
                            "kind": "json", "sibling_fields": siblings,
                        }, source="openapi", auth_only=auth_only)
    return collector.finalize()


def discovery_from_graphql(schema_or_info, gql_url, target_domain=""):
    """Normalise a GraphQL ``__schema`` dict or ``audit_graphql_endpoint`` info.

    Root query/mutation fields become ``kind="graphql"`` vectors (one per
    argument, incl. input-object fields).  Mutations are recorded for
    coverage only — nothing here executes them.
    """
    collector = DiscoveryCollector(gql_url, target_domain=target_domain or None)
    doc = schema_or_info if isinstance(schema_or_info, dict) else {}
    schema = doc.get("__schema") if isinstance(doc.get("__schema"), dict) else doc
    if isinstance(doc.get("data"), dict) and isinstance(doc["data"].get("__schema"), dict):
        schema = doc["data"]["__schema"]

    def _unwrap(type_obj):
        cur = type_obj if isinstance(type_obj, dict) else {}
        required = str(cur.get("kind") or "").upper() == "NON_NULL"
        depth = 0
        while isinstance(cur, dict) and depth < 8:
            if str(cur.get("kind") or "").upper() in ("NON_NULL", "LIST") \
                    and isinstance(cur.get("ofType"), dict):
                cur = cur["ofType"]
                depth += 1
                continue
            break
        return (str(cur.get("name") or ""), str(cur.get("kind") or ""),
                required)

    types = {t["name"]: t for t in (schema.get("types") or [])
             if isinstance(t, dict) and t.get("name")}
    handled = False
    for root_key, op_kind in (("queryType", "query"), ("mutationType", "mutation")):
        root = schema.get(root_key) or {}
        fields = root.get("fields") or []
        if not fields and root.get("name") in types:
            fields = types[root["name"]].get("fields") or []
        for fld in list(fields)[:80]:
            if not isinstance(fld, dict) or not fld.get("name"):
                continue
            fname = str(fld["name"])
            if fname.startswith("__"):
                continue
            handled = True
            collector.add_url(gql_url, source="graphql", method="POST")
            args = fld.get("args") or []
            if not args:
                collector.add_vector({
                    "method": "POST", "url": gql_url, "param": fname,
                    "kind": "graphql",
                    "sibling_fields": {"operation": op_kind, "field": fname},
                }, source="graphql")
            for arg in list(args)[:20]:
                if not isinstance(arg, dict) or not arg.get("name"):
                    continue
                type_name, type_kind, _req = _unwrap(arg.get("type"))
                collector.add_vector({
                    "method": "POST", "url": gql_url,
                    "param": str(arg["name"]), "kind": "graphql",
                    "sibling_fields": {"operation": op_kind, "field": fname,
                                       "arg_type": type_name},
                }, source="graphql")
                if type_kind == "INPUT_OBJECT" and type_name in types:
                    for inf in (types[type_name].get("inputFields") or [])[:20]:
                        if isinstance(inf, dict) and inf.get("name"):
                            collector.add_vector({
                                "method": "POST", "url": gql_url,
                                "param": str(inf["name"]), "kind": "graphql",
                                "sibling_fields": {"operation": op_kind,
                                                   "field": fname,
                                                   "input": str(arg["name"])},
                            }, source="graphql")
    if not handled:
        # audit_graphql_endpoint info shape: query_details / queries / mutations
        for detail in doc.get("query_details") or []:
            if not isinstance(detail, dict) or not detail.get("name"):
                continue
            collector.add_url(gql_url, source="graphql", method="POST")
            args = detail.get("args") or []
            if not args:
                collector.add_vector({
                    "method": "POST", "url": gql_url,
                    "param": str(detail["name"]), "kind": "graphql",
                    "sibling_fields": {"operation": "query",
                                       "field": str(detail["name"])},
                }, source="graphql")
            for arg in args:
                if isinstance(arg, dict) and arg.get("name"):
                    collector.add_vector({
                        "method": "POST", "url": gql_url,
                        "param": str(arg["name"]), "kind": "graphql",
                        "sibling_fields": {"operation": "query",
                                           "field": str(detail["name"])},
                    }, source="graphql")
                    for inf in arg.get("input_fields") or []:
                        if isinstance(inf, dict) and inf.get("name"):
                            collector.add_vector({
                                "method": "POST", "url": gql_url,
                                "param": str(inf["name"]), "kind": "graphql",
                                "sibling_fields": {"operation": "query",
                                                   "field": str(detail["name"])},
                            }, source="graphql")
        for name in list(doc.get("queries") or [])[:40]:
            collector.add_vector({
                "method": "POST", "url": gql_url, "param": str(name),
                "kind": "graphql",
                "sibling_fields": {"operation": "query", "field": str(name)},
            }, source="graphql")
        for name in list(doc.get("mutations") or [])[:40]:
            collector.add_vector({
                "method": "POST", "url": gql_url, "param": str(name),
                "kind": "graphql",
                "sibling_fields": {"operation": "mutation", "field": str(name)},
            }, source="graphql")
    return collector.finalize()


def discovery_from_traffic_bundle(bundle, base_url="", target_domain="",
                                  exclude=None, scope_policy=None):
    """Normalise a HAR/Burp traffic bundle (``core.traffic_import`` shape)."""
    b = bundle if isinstance(bundle, dict) else {}
    source = str(b.get("source_type") or "har").lower()
    if source not in ("har", "burp"):
        source = "har"
    anchor = base_url or (b.get("urls") or [""])[0]
    collector = DiscoveryCollector(
        anchor, target_domain=target_domain or None, exclude=exclude,
        scope_policy=scope_policy)
    for url in b.get("urls") or []:
        collector.add_url(url, source=source)
    for url in b.get("parameterized_endpoints") or []:
        collector.add_url(url, source=source)
    for ep in b.get("api_endpoints") or []:
        parts = str(ep).split(" ", 1)
        if len(parts) == 2:
            collector.add_url(parts[1], source=source, method=parts[0])
    for form in b.get("forms") or []:
        collector.add_form(form, source=source)
    for vec in b.get("api_vectors") or []:
        if isinstance(vec, dict):
            collector.add_vector({
                "method": vec.get("method", "POST"), "url": vec.get("url", ""),
                "param": vec.get("param", ""),
                "kind": vec.get("kind") or vec.get("content_type") or "json",
                "sibling_fields": vec.get("sibling_fields")
                or vec.get("json_template") or {},
            }, source=source)
    for oid in b.get("object_ids") or []:
        collector.add_object_id(oid, source=source)
    for pname in b.get("params") or []:
        collector.add_param(pname, source=source)
    return collector.finalize()


def merge_discovery_results(results, base_url="", target_domain="",
                            exclude=None, scope_policy=None,
                            allow_subdomains=True):
    """Merge ``finalize()``-shaped results / vector lists into one deduped,
    scored result with per-source statistics.  Out-of-scope entries are
    rejected (and reported), never silently kept."""
    collector = DiscoveryCollector(
        base_url, target_domain=target_domain or None, exclude=exclude,
        scope_policy=scope_policy, allow_subdomains=allow_subdomains)
    for result in results or []:
        if isinstance(result, list):
            result = {"vectors": result}
        if not isinstance(result, dict):
            continue
        for vec in result.get("vectors") or result.get("api_vectors") or []:
            if not isinstance(vec, dict):
                continue
            sources = vec.get("sources") or [vec.get("source") or "crawl"]
            for src in sources:
                if vec.get("param"):
                    collector.add_vector(vec, source=src,
                                         auth_only=bool(vec.get("auth_only")),
                                         owner=str(vec.get("owner") or ""))
                else:
                    collector.add_url(vec.get("url", ""), source=src,
                                      method=vec.get("method", "GET"),
                                      auth_only=bool(vec.get("auth_only")),
                                      owner=str(vec.get("owner") or ""))
        for ep in result.get("endpoint_records") or []:
            if isinstance(ep, dict) and ep.get("url"):
                for src in ep.get("sources") or ["crawl"]:
                    collector.add_url(ep["url"], source=src,
                                      method=ep.get("method", "GET"),
                                      auth_only=bool(ep.get("auth_only")),
                                      owner=str(ep.get("owner") or ""))
        for form in result.get("forms") or []:
            src = (form.get("sources") or ["crawl"])[0] \
                if isinstance(form, dict) else "crawl"
            collector.add_form(form, source=src,
                               auth_only=bool(form.get("auth_only")),
                               owner=str(form.get("owner") or ""))
        for oid in result.get("object_ids") or []:
            collector.add_object_id(oid)
        for rejected in result.get("rejected_out_of_scope") or []:
            if isinstance(rejected, dict) and rejected.get("url"):
                collector._reject(rejected["url"],
                                  rejected.get("source") or "crawl")
        for note in result.get("coverage_notes") or []:
            if note not in collector.coverage_notes:
                collector.coverage_notes.append(note)
    return collector.finalize()


# ---------------------------------------------------------------------------
# Bounded JS bundle / lazy-chunk / SourceMap fetching
# ---------------------------------------------------------------------------

_SOURCE_MAPPING_RE = re.compile(r"//#\s*sourceMappingURL=([^\s\"']+)")
_CHUNK_HINT_RE = re.compile(
    r"""["'`]((?:/?_next/static/chunks/|static/chunks/|/assets/|/chunks/)[A-Za-z0-9_\-./]{1,160}\.m?js"""
    r"""|[A-Za-z0-9_\-./]{1,160}\.chunk\.m?js|(?:\./|\.\./|/)[A-Za-z0-9_\-./]{1,160}\.m?js)["'`]""",
    re.I,
)


def extract_js_chunk_urls_from_text(text, base_url, target_domain="",
                                    max_chunks=30):
    """Lazy-chunk URLs referenced by a bundle (Next/Vite/Webpack/dynamic import)."""
    chunks = []
    seen = set()
    for raw in _CHUNK_HINT_RE.findall(str(text or "")[:1024 * 1024]):
        cand = str(raw or "").strip()
        if not cand or "${" in cand or cand.lower().endswith(".map"):
            continue
        if cand.startswith("static/chunks/"):
            origin = urlparse(base_url or "")
            full = "%s://%s/_next/%s" % (origin.scheme, origin.netloc, cand)
        elif cand.startswith("_next/"):
            origin = urlparse(base_url or "")
            full = "%s://%s/%s" % (origin.scheme, origin.netloc, cand)
        else:
            full = urljoin(base_url or "", cand)
        parsed = urlparse(full)
        if parsed.scheme not in ("http", "https"):
            continue
        if not (parsed.path or "").lower().endswith(_SCRIPT_EXTS):
            continue
        host = (parsed.hostname or "").lower()
        dom = (target_domain or "").lower()
        if dom and host != dom and not host.endswith("." + dom):
            continue
        if full not in seen:
            seen.add(full)
            chunks.append(full)
            if len(chunks) >= max_chunks:
                break
    return chunks


def fetch_js_discovery(session, script_urls, base_url, target_domain="",
                       max_scripts=20, max_chunks=15, exclude=None,
                       scope_policy=None, allow_subdomains=True,
                       cancel_event=None, source="js", auth_only=False,
                       owner=""):
    """Bounded fetch of JS bundles + one lazy-chunk wave + SourceMaps.

    Same-scope only; each bundle's ``sourceMappingURL`` (or ``<bundle>.map``)
    is fetched once.  Returns a ``finalize()`` dict plus ``scripts_fetched``,
    ``chunks_fetched`` and ``sourcemaps``.
    """
    collector = DiscoveryCollector(
        base_url, target_domain=target_domain or None, exclude=exclude,
        scope_policy=scope_policy, allow_subdomains=allow_subdomains)
    queue = deque()
    queued = set()
    for url in script_urls or []:
        concrete = normalize_discovery_url(url, base_url)
        if concrete and concrete not in queued and collector.allows(concrete) \
                and urlparse(concrete).path.lower().endswith(_SCRIPT_EXTS):
            queued.add(concrete)
            queue.append((concrete, 0))
    scripts_fetched = []
    chunks_fetched = []
    sourcemaps = []
    budget = max(0, int(max_scripts or 0)) + max(0, int(max_chunks or 0))
    while queue and len(scripts_fetched) + len(chunks_fetched) < budget:
        if cancel_event is not None and cancel_event.is_set():
            break
        js_url, wave = queue.popleft()
        if wave == 0 and len(scripts_fetched) >= max(0, int(max_scripts or 0)):
            continue
        if wave > 0 and len(chunks_fetched) >= max(0, int(max_chunks or 0)):
            continue
        try:
            resp = session.request("GET", js_url, follow_redirects=True,
                                   allow_reauth=False)
        except ScanCancelled:
            raise
        except Exception:
            continue
        if wave == 0:
            scripts_fetched.append(js_url)
        else:
            chunks_fetched.append(js_url)
        if resp.get("status") != 200 or not resp.get("body"):
            continue
        body = resp["body"]
        final_url = resp.get("url") or js_url
        if not collector.allows(final_url):
            collector._reject(final_url, source)
            continue
        for vec in extract_text_routes(body, final_url,
                                       target_domain=target_domain,
                                       source=source, max_routes=150):
            if vec.get("param"):
                collector.add_vector(vec, source=source,
                                     auth_only=auth_only, owner=owner)
            else:
                collector.add_url(vec["url"], source=source,
                                  method=vec.get("method", "GET"),
                                  auth_only=auth_only, owner=owner)
        if wave == 0:
            for chunk in extract_js_chunk_urls_from_text(
                    body, final_url, target_domain=target_domain):
                if chunk not in queued and collector.allows(chunk):
                    queued.add(chunk)
                    queue.append((chunk, 1))
        # SourceMap: explicit sourceMappingURL wins over the .map guess.
        map_url = ""
        m = _SOURCE_MAPPING_RE.search(body[-8192:])
        if m and not m.group(1).startswith("data:"):
            map_url = urljoin(final_url, m.group(1).strip())
        elif final_url.split("?")[0].lower().endswith(_SCRIPT_EXTS):
            map_url = final_url.split("?")[0] + ".map"
        if map_url and collector.allows(map_url):
            try:
                map_resp = session.request("GET", map_url,
                                           follow_redirects=False,
                                           allow_reauth=False)
            except ScanCancelled:
                raise
            except Exception:
                map_resp = None
            if map_resp and map_resp.get("status") == 200 \
                    and '"sources"' in (map_resp.get("body") or ""):
                sm = extract_sourcemap_discovery(
                    map_resp["body"], final_url, target_domain=target_domain)
                sourcemaps.append({
                    "url": map_url, "sources_count": sm["sources_count"],
                    "sample_sources": sm["sample_sources"],
                })
                for vec in sm["vectors"]:
                    collector.add_vector(vec, source="sourcemap",
                                         auth_only=auth_only, owner=owner)
                for ep in sm["endpoint_records"]:
                    collector.add_url(ep["url"], source="sourcemap",
                                      method=ep["method"],
                                      auth_only=auth_only, owner=owner)
    out = collector.finalize()
    out.update({
        "scripts_fetched": scripts_fetched,
        "chunks_fetched": chunks_fetched,
        "sourcemaps": sourcemaps,
    })
    return out


# ---------------------------------------------------------------------------
# Authenticated deep crawl
# ---------------------------------------------------------------------------

def session_expired_signal(resp, requested_url=""):
    """Return a short reason string if ``resp`` looks like an expired session
    (401, redirect to a login page, or a login form served for a protected
    URL), else ``""``.  A bare 403 is *not* expiry — it is authorisation."""
    if not isinstance(resp, dict):
        return ""
    status = int(resp.get("status") or 0)
    if status == 401:
        return "http-401"
    headers_lower = resp.get("headers_lower") or {}
    location = headers_lower.get("location") or (resp.get("headers") or {}).get("Location") or ""
    if status in (301, 302, 303, 307, 308) and location:
        target = urljoin(requested_url or resp.get("url") or "", location)
        if is_login_url(target) and not is_login_url(requested_url):
            return "redirect-to-login"
    final_url = resp.get("url") or ""
    if final_url and requested_url and is_login_url(final_url) \
            and not is_login_url(requested_url) \
            and urlparse(final_url).path != urlparse(requested_url).path:
        return "redirect-to-login"
    body = resp.get("body") or ""
    if status == 200 and body and not is_login_url(requested_url):
        req_path = (urlparse(requested_url).path or "").lower()
        protected_hint = any(tok in req_path for tok in (
            "admin", "account", "dashboard", "profile", "api", "private",
            "internal", "settings", "billing", "orders", "users"))
        if protected_hint and re.search(
                r"<input\b[^>]*type\s*=\s*[\"']password[\"']", body, re.I) \
                and re.search(r"<form\b[^>]*action\s*=\s*[\"'][^\"']*"
                              r"(?:login|signin|sign-in)", body, re.I):
            return "login-form"
    return ""


class _AuthPageParser(HTMLParser):
    """Links, scripts and forms (with input values) from an authed page."""

    def __init__(self, base_url):
        super().__init__()
        self.base_url = base_url
        self.links = []
        self.scripts = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "a" and attr.get("href"):
            self.links.append(urljoin(self.base_url, attr["href"]))
        elif tag == "iframe" and attr.get("src"):
            self.links.append(urljoin(self.base_url, attr["src"]))
        elif tag == "meta" and str(attr.get("http-equiv", "")).lower() == "refresh":
            m = re.search(r"url\s*=\s*([^;]+)", str(attr.get("content", "")), re.I)
            if m:
                self.links.append(urljoin(self.base_url, m.group(1).strip(" \"'")))
        elif tag == "link" and attr.get("href"):
            full = urljoin(self.base_url, attr["href"])
            rel = str(attr.get("rel", "")).lower()
            if "modulepreload" in rel or urlparse(full).path.lower().endswith(_SCRIPT_EXTS):
                self.scripts.append(full)
            elif "stylesheet" not in rel and "icon" not in rel:
                self.links.append(full)
        elif tag == "script" and attr.get("src"):
            self.scripts.append(urljoin(self.base_url, attr["src"]))
        elif tag == "form":
            self._form = {
                "action": urljoin(self.base_url, attr.get("action", "") or ""),
                "method": str(attr.get("method", "GET")).upper(),
                "enctype": str(attr.get("enctype", "") or "").lower(),
                "inputs": [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = attr.get("name")
            itype = str(attr.get("type", tag)).lower()
            if name and itype not in ("submit", "button", "reset", "image"):
                entry = {"name": name, "type": itype}
                if attr.get("value"):
                    entry["value"] = attr["value"]
                self._form["inputs"].append(entry)

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def _urls_in_json(obj, base_url, max_items=60):
    urls = []
    queue = deque([(obj, 0)])
    visited = 0
    while queue and len(urls) < max_items and visited < 2000:
        node, depth = queue.popleft()
        visited += 1
        if depth > 6:
            continue
        if isinstance(node, dict):
            for key, val in list(node.items())[:60]:
                if isinstance(val, str) and (
                        val.startswith(("/", "http://", "https://"))):
                    if str(key).lower() in ("url", "href", "link", "self",
                                            "next", "path", "endpoint") \
                            or "/api/" in val:
                        urls.append(urljoin(base_url, val))
                elif isinstance(val, (dict, list)):
                    queue.append((val, depth + 1))
        elif isinstance(node, list):
            for item in node[:40]:
                if isinstance(item, (dict, list)):
                    queue.append((item, depth + 1))
    return urls


def _crawl_one_account(label, session, profile, base_url, collector, seeds,
                       max_pages, max_depth, max_scripts, cancel_event,
                       max_refreshes):
    """Priority-frontier GET-only crawl for one authenticated account."""
    account = {
        "label": label, "authenticated": False, "type": "",
        "pages_visited": 0, "scripts_fetched": 0, "session_expired": False,
        "expiry_signals": [], "refresh_attempts": 0, "refresh_succeeded": 0,
        "login_redirects": 0, "skipped_destructive": [], "endpoints": [],
        "object_ids": [], "detail": "",
    }
    frontier = []  # (neg_score, depth, seq, url)
    seq = [0]
    queued = set()
    visited = set()
    script_urls = []

    def _enqueue(url, depth):
        concrete = normalize_discovery_url(url, base_url)
        if not concrete or concrete in queued or concrete in visited:
            return
        if not collector.allows(concrete):
            collector._reject(concrete, "auth-crawl")
            return
        if is_destructive_url(concrete):
            if concrete not in account["skipped_destructive"]:
                account["skipped_destructive"].append(concrete)
            return
        if is_login_url(concrete):
            return
        if urlparse(concrete).path.lower().endswith(_STATIC_EXTS + _SCRIPT_EXTS):
            return
        queued.add(concrete)
        score, _ = score_discovery_vector("GET", concrete, "", "route",
                                          True, label, "auth-crawl")
        seq[0] += 1
        frontier.append((-score, depth, seq[0], concrete))

    for seed in seeds:
        _enqueue(seed, 0)

    def _drain_frontier():
        while frontier and account["pages_visited"] < max_pages:
            if cancel_event is not None and cancel_event.is_set():
                break
            frontier.sort()
            _neg, depth, _s, url = frontier.pop(0)
            if url in visited or depth > max_depth:
                continue
            visited.add(url)
            resp = None
            # One bounded refresh+retry per expiry episode; never a loop.
            for attempt in range(2):
                try:
                    resp = session.request("GET", url, follow_redirects=False,
                                           allow_reauth=False)
                except ScanCancelled:
                    raise
                except Exception as exc:
                    account["detail"] = "request failed: %s" % exc
                    resp = None
                    break
                signal = session_expired_signal(resp, url)
                if not signal:
                    break
                account["expiry_signals"].append({"url": url, "signal": signal})
                if signal == "redirect-to-login":
                    account["login_redirects"] += 1
                can_refresh = (
                    attempt == 0 and profile and is_refreshable_profile(profile)
                    and account["refresh_attempts"] < max_refreshes)
                if not can_refresh:
                    account["session_expired"] = True
                    break
                account["refresh_attempts"] += 1
                try:
                    refreshed = refresh_session_profile(session, profile, base_url)
                except ScanCancelled:
                    raise
                except Exception:
                    refreshed = False
                if not refreshed:
                    account["session_expired"] = True
                    break
                account["refresh_succeeded"] += 1
            if account["session_expired"]:
                break
            if not resp:
                continue
            account["pages_visited"] += 1
            status = int(resp.get("status") or 0)
            headers_lower = resp.get("headers_lower") or {}
            if status in (301, 302, 303, 307, 308):
                location = headers_lower.get("location") or ""
                if location:
                    target = urljoin(url, location)
                    if collector.allows(target) and not is_login_url(target):
                        collector.add_url(target, source="auth-crawl",
                                          auth_only=True, owner=label)
                        _enqueue(target, depth)
                    elif not collector.allows(target):
                        collector._reject(target, "auth-crawl")
                continue
            collector.add_url(url, source="auth-crawl", auth_only=True, owner=label)
            if url not in account["endpoints"]:
                account["endpoints"].append(url)
            if status >= 400:
                continue
            body = resp.get("body") or ""
            content_type = headers_lower.get("content-type", "").lower()
            parsed_json = None
            if "json" in content_type or body.lstrip()[:1] in ("{", "["):
                try:
                    parsed_json = json.loads(body)
                except Exception:
                    parsed_json = None
            if parsed_json is not None:
                for oid in harvest_object_ids(parsed_json, url=url, owner=label,
                                              source="auth-crawl"):
                    collector.add_object_id(oid, source="auth-crawl")
                    if oid not in account["object_ids"]:
                        account["object_ids"].append(oid)
                for pname in _json_param_names(parsed_json):
                    collector.add_param(pname, source="auth-crawl")
                for linked in _urls_in_json(parsed_json, url):
                    collector.add_url(linked, source="auth-crawl",
                                      auth_only=True, owner=label)
                    _enqueue(linked, depth + 1)
                # Collection -> object URL synthesis: /api/orders + [{id: 5001}]
                items = parsed_json if isinstance(parsed_json, list) else None
                if items is None and isinstance(parsed_json, dict):
                    for key in ("data", "items", "results", "records"):
                        if isinstance(parsed_json.get(key), list):
                            items = parsed_json[key]
                            break
                if items:
                    collection = url.split("?", 1)[0].rstrip("/")
                    for item in items[:20]:
                        if isinstance(item, dict):
                            for id_key in ("id", "uuid", "_id"):
                                val = item.get(id_key)
                                if isinstance(val, (str, int)) and str(val):
                                    obj_url = "%s/%s" % (collection, quote(str(val), safe=""))
                                    collector.add_url(obj_url, source="auth-crawl",
                                                      auth_only=True, owner=label)
                                    collector.add_object_id({
                                        "value": str(val), "param": id_key,
                                        "location": "json", "url": obj_url,
                                        "owner": label,
                                        "resource": collection.rsplit("/", 1)[-1],
                                    }, source="auth-crawl")
                                    _enqueue(obj_url, depth + 1)
                                    break
            if "<" in body[:2048] or "html" in content_type:
                parser = _AuthPageParser(url)
                try:
                    parser.feed(body)
                except Exception:
                    pass
                for link in parser.links:
                    clean = str(link).split("#")[0]
                    if collector.allows(clean):
                        collector.add_url(clean, source="auth-crawl",
                                          auth_only=True, owner=label)
                        _enqueue(clean, depth + 1)
                    else:
                        collector._reject(clean, "auth-crawl")
                for form in parser.forms:
                    collector.add_form(form, source="auth-crawl",
                                       auth_only=True, owner=label)
                    if form["method"] == "GET":
                        _enqueue(form["action"], depth + 1)
                for script in parser.scripts:
                    if script not in script_urls:
                        script_urls.append(script)
            # Inline JS / JSON-ish text routes on any page type.
            for vec in extract_text_routes(body, url,
                                           target_domain=collector.target_domain,
                                           source="auth-crawl", max_routes=80):
                if vec.get("param"):
                    collector.add_vector(vec, source="auth-crawl",
                                         auth_only=True, owner=label)
                else:
                    collector.add_url(vec["url"], source="auth-crawl",
                                      method=vec.get("method", "GET"),
                                      auth_only=True, owner=label)
                if vec.get("method", "GET") == "GET":
                    _enqueue(vec["url"], depth + 1)

    _drain_frontier()

    if script_urls and max_scripts > 0 and not account["session_expired"]:
        js = fetch_js_discovery(
            session, script_urls, base_url,
            target_domain=collector.target_domain,
            max_scripts=max_scripts, max_chunks=max(0, max_scripts // 2),
            exclude=collector.exclude, scope_policy=collector.scope_policy,
            allow_subdomains=collector.allow_subdomains,
            cancel_event=cancel_event, source="js",
            auth_only=True, owner=label)
        account["scripts_fetched"] = len(js["scripts_fetched"]) + len(js["chunks_fetched"])
        account["sourcemaps"] = js["sourcemaps"]
        for vec in js["vectors"]:
            collector.add_vector(vec, source=(vec.get("sources") or ["js"])[0],
                                 auth_only=True, owner=label)
            # JS-discovered GET routes are worth one bounded follow-up pass
            # only via seeds on the next run; record, don't fetch blindly.
        for ep in js["endpoint_records"]:
            for src in ep.get("sources") or ["js"]:
                collector.add_url(ep["url"], source=src, method=ep["method"],
                                  auth_only=True, owner=label)
        for oid in js["object_ids"]:
            collector.add_object_id(oid)
        # Bounded second pass: GET routes that only exist inside JS bundles
        # (auth-only API surface) get crawled with the remaining page budget.
        for ep in js["endpoint_records"]:
            if ep["method"] == "GET":
                _enqueue(ep["url"], 1)
        _drain_frontier()
    return account


def run_authenticated_crawl(base_url, primary_profile=None,
                            secondary_profile=None, seed_urls=None,
                            known_endpoints=None, primary_headers=None,
                            secondary_headers=None,
                            max_pages_per_account=30, max_depth=3,
                            max_scripts=20, timeout=10.0, proxy=None,
                            exclude=None, scope_policy=None,
                            allow_subdomains=False, cancel_event=None,
                            session_factory=None,
                            include_unauthenticated_probe=True,
                            max_unauthenticated_probes=40,
                            max_refreshes_per_account=1):
    """Authenticated deep crawl for primary (+ optional secondary) accounts.

    Profiles are the existing declarative auth profiles (dict or JSON path,
    see ``core.auth``); ``primary_headers``/``secondary_headers`` cover the
    coordinator's already-authenticated header state.  Each account gets an
    isolated session.  Only GETs are issued, destructive paths are skipped,
    scope defaults to the exact target host (credentials must not leak to
    subdomains unless ``allow_subdomains=True``), and an expired session is
    refreshed at most ``max_refreshes_per_account`` times before that
    account's crawl stops — never a login loop.

    Returns a ``finalize()``-shaped dict plus ``enabled``, ``accounts``
    (per-account telemetry), ``auth_only_endpoints`` (confirmed by a bounded
    unauthenticated differential probe when enabled), ``primary_object_ids``
    / ``primary_object_urls`` for Module 12 BOLA, and ``coverage_notes``
    (including the explicit note when no auth is configured).
    """
    base_url = normalize_url(base_url)
    target_domain = (urlparse(base_url).hostname or "").lower()
    collector = DiscoveryCollector(
        base_url, target_domain=target_domain, exclude=exclude,
        scope_policy=scope_policy, allow_subdomains=allow_subdomains,
        max_vectors=1000)
    accounts_spec = []
    for label, profile, headers in (
            ("primary", primary_profile, primary_headers),
            ("secondary", secondary_profile, secondary_headers)):
        prof = load_auth_profile(profile) if profile else {}
        if prof or headers:
            accounts_spec.append((label, prof, dict(headers or {})))
    if not accounts_spec:
        collector.coverage_notes.append(
            "Authenticated deep crawl not run: no auth profile configured "
            "(--auth-profile / --auth-profile-secondary); auth-only surface "
            "and primary-owned object IDs were NOT harvested, so BOLA/IDOR "
            "coverage is limited to unauthenticated discovery.")
        out = collector.finalize()
        out.update({"enabled": False, "accounts": {}})
        return out
    if len(accounts_spec) == 1:
        collector.coverage_notes.append(
            "Only one auth profile configured: authenticated surface was "
            "harvested, but cross-account BOLA/IDOR differential needs a "
            "secondary profile (--auth-profile-secondary).")

    seeds = [base_url]
    for url in list(seed_urls or []) + list(known_endpoints or []):
        if not url:
            continue
        text = str(url).strip()
        m_method = re.match(r"^(GET|POST|PUT|PATCH|DELETE)\s+(https?://\S+)$",
                            text, re.I)
        if m_method:
            # api_endpoints-style seed: record it; only GETs are crawlable.
            collector.add_url(m_method.group(2), source="auth-crawl",
                              method=m_method.group(1).upper())
            if m_method.group(1).upper() != "GET":
                continue
            text = m_method.group(2)
        if text not in seeds:
            seeds.append(text)
    accounts = {}
    for label, profile, headers in accounts_spec:
        if cancel_event is not None and cancel_event.is_set():
            break
        account_seeds = list(seeds)
        for seed in profile_seed_urls(profile, base_url):
            if seed not in account_seeds:
                account_seeds.append(seed)
        session = session_factory() if session_factory else PersistentSession(
            timeout=timeout, proxy_url=proxy, follow_redirects=False,
            cancel_event=cancel_event)
        try:
            if headers:
                session.default_headers.update(headers)
            auth_type = "headers"
            authenticated = bool(headers)
            detail = "pre-authenticated headers" if headers else ""
            if profile:
                auth_res = authenticate_session(
                    session, profile, base_url, register_refresh=False,
                    quiet=True)
                authenticated = bool(auth_res.get("authenticated"))
                auth_type = str(auth_res.get("type") or "")
                detail = str(auth_res.get("detail") or "")
            if not authenticated:
                accounts[label] = {
                    "label": label, "authenticated": False, "type": auth_type,
                    "pages_visited": 0, "scripts_fetched": 0,
                    "session_expired": False, "expiry_signals": [],
                    "refresh_attempts": 0, "refresh_succeeded": 0,
                    "login_redirects": 0, "skipped_destructive": [],
                    "endpoints": [], "object_ids": [], "detail": detail,
                }
                collector.coverage_notes.append(
                    "Authenticated crawl skipped for %s account: %s"
                    % (label, detail or "authentication failed"))
                continue
            print_info("Authenticated deep crawl (%s account, max %d pages)..."
                       % (label, int(max_pages_per_account)))
            account = _crawl_one_account(
                label, session, profile, base_url, collector, account_seeds,
                max_pages=max(1, int(max_pages_per_account)),
                max_depth=max(0, int(max_depth)),
                max_scripts=max(0, int(max_scripts)),
                cancel_event=cancel_event,
                max_refreshes=max(0, int(max_refreshes_per_account)))
            account["authenticated"] = True
            account["type"] = auth_type
            if detail and not account.get("detail"):
                account["detail"] = detail
            accounts[label] = account
            if account["session_expired"]:
                collector.coverage_notes.append(
                    "%s session expired during authenticated crawl "
                    "(refresh attempts: %d); crawl for that account stopped "
                    "instead of looping on the login page."
                    % (label, account["refresh_attempts"]))
        finally:
            try:
                session.close()
            except Exception:
                pass

    # Bounded unauthenticated differential: confirm which harvested GET
    # endpoints are truly auth-only (401/403/login-redirect without creds).
    if include_unauthenticated_probe and accounts:
        known = {normalize_discovery_url(u, base_url)
                 for u in (known_endpoints or [])}
        candidates = []
        seen_cand = set()
        for ep in collector.finalize()["endpoint_records"]:
            url = ep["url"]
            if ep["method"] != "GET" or url in seen_cand:
                continue
            if is_login_url(url) or is_destructive_url(url):
                continue
            if urlparse(url).path.lower().endswith(_STATIC_EXTS + _SCRIPT_EXTS):
                continue
            seen_cand.add(url)
            candidates.append(ep)
        candidates.sort(key=lambda e: -e["score"])
        probe_session = session_factory() if session_factory else PersistentSession(
            timeout=timeout, proxy_url=proxy, follow_redirects=False,
            cancel_event=cancel_event)
        try:
            # A factory may return a pre-authenticated session; the probe
            # must be credential-free to mean anything.
            probe_session.default_headers = {}
            if hasattr(probe_session, "_cookies"):
                probe_session._cookies = {}
            for ep in candidates[:max(0, int(max_unauthenticated_probes))]:
                if cancel_event is not None and cancel_event.is_set():
                    break
                url = ep["url"]
                try:
                    resp = probe_session.request(
                        "GET", url, follow_redirects=False, allow_reauth=False)
                except ScanCancelled:
                    raise
                except Exception:
                    continue
                status = int(resp.get("status") or 0)
                signal = session_expired_signal(resp, url)
                if status in (401, 403) or signal:
                    collector.mark_auth_only(
                        url, evidence="unauthenticated probe: HTTP %d%s"
                        % (status, (" " + signal) if signal else ""))
                elif status == 200 and url not in known:
                    # Publicly reachable: not auth-only despite being found
                    # behind login navigation.
                    for record in collector._endpoints.values():
                        if record["url"] == url and record["method"] == "GET":
                            record["auth_only"] = False
                            record["auth_only_evidence"] = \
                                "unauthenticated probe: HTTP 200 (public)"
        finally:
            try:
                probe_session.close()
            except Exception:
                pass

    out = collector.finalize()
    out["enabled"] = True
    out["accounts"] = accounts
    print_success(
        "Authenticated crawl complete: %d endpoint(s), %d auth-only, "
        "%d primary object ID(s), %d DAST vector(s)."
        % (len(out["endpoints"]),
           out["discovery_stats"]["auth_only_endpoints"],
           len(out["primary_object_ids"]), len(out["api_vectors"])))
    return out
