"""
Web Spider & Crawler Module v2 (Concurrent BFS, robots.txt & sitemap.xml seeding).

Parses HTML, forms (<input>, <textarea>, <select>), external JS bundles, and SourceMaps
(.js.map), detects hardcoded secrets, extracts JS library versions across all crawled pages,
audits POST forms for anti-CSRF token hygiene, and runs multi-endpoint parameter mining.
"""

import re
import json
import threading
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qs
from concurrent.futures import as_completed

from core.config import DEFAULT_TIMEOUT
from core.concurrency import ScanThreadPool, ScanCancelled
from core.http_client import PersistentSession, managed_session, normalize_url
from core.discovery import (
    DiscoveryCollector,
    extract_sourcemap_discovery,
    extract_text_routes,
    run_authenticated_crawl,  # noqa: F401  (re-exported for the coordinator)
)
from core.scope import is_excluded as _scope_excluded
from core.secrets import scan_secrets
from core.ui import print_info, print_success, print_warning, print_table, Colors
from modules.headers_tech import JS_LIB_VERSION_REGEX
from modules.param_miner import mine_parameters

JS_ENDPOINT_REGEX = re.compile(
    r"""(?i)["']((?:/api/|/v[0-9]+/|/graphql|/rest/|/auth/|/[a-zA-Z0-9_\-\.]+\.(?:json|php|action|do|jsp|asp|aspx))[a-zA-Z0-9_\-\./\?&=]*)["']"""
)
JS_TEMPLATE_ROUTE_REGEX = re.compile(
    r"""`[^`\n]{0,80}\$\{[^}\n]{1,64}\}((?:/api/|/rest/|/v[0-9]+/|/graphql|/auth/)[a-zA-Z0-9_\-\./\?&=${}%]+)`""",
    re.I,
)
JS_ROUTE_LITERAL_REGEX = re.compile(
    r"""(["'`])(/(?:[a-zA-Z0-9_\-]+(?:/[a-zA-Z0-9_\-${}.?=&#%]+){0,6}))\1"""
)
FULL_URL_REGEX = re.compile(r"""https?://[a-zA-Z0-9.\-]+(?::\d+)?/[a-zA-Z0-9_\-./?=&%#]*""")
WS_URL_REGEX = re.compile(r"""wss?://[a-zA-Z0-9.\-]+(?::\d+)?(?:/[a-zA-Z0-9_\-./?=&%#]*)?""", re.I)
WS_CTOR_REGEX = re.compile(r"""new\s+WebSocket\s*\(\s*["'`](/[^"'`\s]{1,160})["'`]""")
GRPC_METHOD_REGEX = re.compile(r"""["'`](/[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+\.[A-Z][A-Za-z0-9_]+/[A-Z][A-Za-z0-9_]+)["'`]""")
GRPC_HINT_REGEX = re.compile(r"""application/grpc-web|grpc-web-text|GrpcWebClientBase""", re.I)
NEXT_DATA_REGEX = re.compile(r"""<script[^>]+id=["']__NEXT_DATA__["'][^>]*>(.*?)</script>""", re.I | re.S)
JS_CHUNK_REGEX = re.compile(
    r"""["'`]((?:(?:/?_next/static/chunks/|static/chunks/|/assets/|/chunks/)[A-Za-z0-9_\-./]{1,160}\.m?js|/?_next/static/[A-Za-z0-9_\-]{1,64}/_(?:build|ssg)Manifest\.js|[A-Za-z0-9_\-./]{1,160}\.chunk\.m?js))(?:\?[A-Za-z0-9_\-=&%.]{0,80})?["'`]""",
    re.I,
)
JS_DYNAMIC_IMPORT_REGEX = re.compile(
    r"""\bimport\s*\(\s*(?:/\*[^*]{0,120}\*/\s*)*["'`]((?:\./|\.\./|/)[A-Za-z0-9_\-./]{1,160}\.m?js)(?:\?[A-Za-z0-9_\-=&%.]{0,80})?["'`]\s*\)""",
    re.I,
)
TEMPLATE_VAR_REGEX = re.compile(r"\$\{[^}]+\}")
_DIR_LISTING_RE = re.compile(r"<title>\s*((?:Index of /|listing directory /|Directory listing for /)[^<]{0,120})\s*</title>", re.I)
_MIME_PREFIXES = ("/json", "/xml", "/html", "/plain", "/javascript", "/octet-stream", "/x-www-form-urlencoded", "/pdf")
STATIC_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".ico", ".woff", ".woff2", ".ttf", ".pdf", ".mp4", ".webp", ".map", ".js", ".mjs")
CSRF_FIELD_HINTS = ("csrf", "xsrf", "_token", "authenticity_token", "__requestverificationtoken", "nonce", "antiforgery")
SITEMAP_LOC_REGEX = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)


class LinkExtractor(HTMLParser):
    """Extracts internal links, form inputs/textareas/selects, and script sources from HTML."""

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.links = set()
        self.forms = []
        self.scripts = set()
        self.preloaded_scripts = set()
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)

        if tag == "a" and attrs_dict.get("href"):
            self.links.add(urljoin(self.base_url, attrs_dict["href"]))

        elif tag == "link" and attrs_dict.get("href"):
            full_href = urljoin(self.base_url, attrs_dict["href"])
            rel_tokens = set(str(attrs_dict.get("rel", "")).lower().split())
            as_val = str(attrs_dict.get("as", "")).lower()
            path_low = urlparse(full_href).path.lower()
            if (
                "modulepreload" in rel_tokens
                or ("preload" in rel_tokens and as_val == "script")
                or path_low.endswith((".js", ".mjs"))
            ):
                self.scripts.add(full_href)
                self.preloaded_scripts.add(full_href)
            else:
                self.links.add(full_href)

        elif tag == "iframe" and attrs_dict.get("src"):
            self.links.add(urljoin(self.base_url, attrs_dict["src"]))

        elif tag == "form":
            action = urljoin(self.base_url, attrs_dict.get("action", "") or "")
            method = attrs_dict.get("method", "GET").upper()
            # Preserve enctype so DAST can route multipart/file forms to the
            # dedicated upload checker instead of generic form probes.
            enctype = str(attrs_dict.get("enctype", "") or "").strip().lower()
            self._current_form = {"action": action, "method": method, "enctype": enctype, "inputs": []}
            self.forms.append(self._current_form)

        elif tag in ("input", "textarea", "select") and self._current_form is not None:
            name = attrs_dict.get("name")
            itype = attrs_dict.get("type", tag).lower()
            if name and itype not in ("submit", "button", "reset", "image"):
                self._current_form["inputs"].append({"name": name, "type": itype})

        elif tag == "script" and attrs_dict.get("src"):
            self.scripts.add(urljoin(self.base_url, attrs_dict["src"]))

    def handle_endtag(self, tag):
        if tag == "form":
            self._current_form = None


def is_same_domain(url: str, target_domain: str) -> bool:
    """Verify URL host belongs to target_domain or its subdomains."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    target = (target_domain or "").lower()
    if not host or not target:
        return False
    return host == target or host.endswith("." + target)


def _extract_query_params(url: str, params_set: set):
    parsed = urlparse(url)
    if parsed.query:
        for param in parse_qs(parsed.query, keep_blank_values=True):
            if param:
                params_set.add(param)


def _is_excluded(url: str, exclude: list) -> bool:
    """Delegate to unified core.scope.is_excluded."""
    return _scope_excluded(url, exclude)


def _audit_form_csrf(form: dict):
    """Passive CSRF hygiene audit for state-changing POST forms."""
    if form.get("method", "GET").upper() != "POST":
        return None
    inputs = form.get("inputs", [])
    if not inputs:
        return None
    for inp in inputs:
        name = str(inp.get("name", "")).lower()
        if any(hint in name for hint in CSRF_FIELD_HINTS):
            return None
    field_names = ", ".join(inp["name"] for inp in inputs[:6])
    return {
        "action": form.get("action", "-"),
        "severity": "LOW",
        "detail": f"POST form ({field_names}) has no apparent anti-CSRF hidden token field.",
    }


def _seed_robots_and_sitemap(session: PersistentSession, base_url: str, target_domain: str, exclude: list) -> list:
    """Harvest seed URLs from /robots.txt (Allow/Disallow/Sitemap) and /sitemap.xml."""
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    seeds = []
    sitemap_urls = [f"{origin}/sitemap.xml"]

    try:
        r = session.request("GET", f"{origin}/robots.txt", follow_redirects=True)
        if r["status"] == 200 and r["body"] and "<html" not in r["body"][:256].lower():
            for line in r["body"].splitlines():
                line = line.split("#", 1)[0].strip()
                if not line or ":" not in line:
                    continue
                key, val = line.split(":", 1)
                k = key.strip().lower()
                v = val.strip()
                if not v:
                    continue
                if k == "sitemap":
                    sm = urljoin(origin + "/", v)
                    if is_same_domain(sm, target_domain) and sm not in sitemap_urls:
                        sitemap_urls.append(sm)
                elif k in ("allow", "disallow") and v.startswith("/") and "*" not in v and len(v) > 1:
                    full = urljoin(origin + "/", v)
                    if not _is_excluded(full, exclude) and not full.lower().endswith(STATIC_EXTENSIONS):
                        seeds.append(full)
    except ScanCancelled:
        raise
    except Exception:
        pass

    for sm_url in sitemap_urls[:3]:
        try:
            r = session.request("GET", sm_url, follow_redirects=True)
            if r["status"] == 200 and "<loc>" in r["body"].lower():
                for loc in SITEMAP_LOC_REGEX.findall(r["body"])[:40]:
                    loc = loc.strip()
                    if is_same_domain(loc, target_domain) and not _is_excluded(loc, exclude):
                        if not loc.lower().split("?")[0].endswith(STATIC_EXTENSIONS):
                            seeds.append(loc)
        except ScanCancelled:
            raise
        except Exception:
            pass

    return list(dict.fromkeys(seeds))[:30]


def extract_js_routes(text: str, base_url: str, target_domain: str) -> tuple:
    """Extract relative API/app routes, normalized template-literal paths, and in-scope URLs from JS.

    Backed by ``core.discovery.extract_text_routes`` (fetch/axios/XHR call
    sites with method+body keys, template literals, string concatenation,
    router paths, GraphQL variables); legacy regexes remain as a fallback.
    Returns ``(endpoints, hosts)`` sorted by discovery score.
    """
    if not text:
        return [], []
    endpoints = []
    hosts = []
    seen_ep = set()
    seen_hosts = set()
    scored = {}

    def _add_ep(raw_route: str, score: int = 0):
        cleaned = TEMPLATE_VAR_REGEX.sub("1", raw_route.strip())
        path_only = cleaned.split("?", 1)[0].lower()
        if any(path_only.endswith(ext) for ext in STATIC_EXTENSIONS):
            return
        if path_only in _MIME_PREFIXES or path_only.startswith("//"):
            return
        full = urljoin(base_url, cleaned)
        if is_same_domain(full, target_domain):
            if full not in seen_ep:
                seen_ep.add(full)
                endpoints.append(full)
            scored[full] = max(scored.get(full, 0), score)

    for vec in extract_text_routes(text, base_url, target_domain=target_domain,
                                   source="js", max_routes=200):
        _add_ep(vec["url"], score=vec.get("score", 0))

    for tm in JS_TEMPLATE_ROUTE_REGEX.findall(text):
        _add_ep(tm)

    for jm in JS_ENDPOINT_REGEX.findall(text):
        _add_ep(jm)

    for _, route in JS_ROUTE_LITERAL_REGEX.findall(text):
        # Skip single-segment noise unless clearly API/admin/auth/config-like or multi-segment
        if route.count("/") >= 2 or any(k in route.lower() for k in ("api", "auth", "admin", "user", "order", "graphql", "upload", "token", "login", "v1", "v2")):
            _add_ep(route)

    for full_u in FULL_URL_REGEX.findall(text):
        parsed = urlparse(full_u)
        if is_same_domain(full_u, target_domain):
            h = (parsed.hostname or "").lower()
            if h and h not in seen_hosts:
                seen_hosts.add(h)
                hosts.append(h)
            if not any((parsed.path or "").lower().endswith(ext) for ext in STATIC_EXTENSIONS):
                if full_u not in seen_ep:
                    seen_ep.add(full_u)
                    endpoints.append(full_u)

    endpoints.sort(key=lambda u: (-scored.get(u, 0), u))
    return endpoints[:120], hosts


def extract_js_chunk_urls(text: str, base_url: str, target_domain: str) -> list:
    """Extract lazy-loaded SPA JS chunk URLs (Next.js, Vite, Webpack, dynamic import())."""
    if not text:
        return []
    parsed_base = urlparse(base_url or "")
    origin = f"{parsed_base.scheme}://{parsed_base.netloc}" if parsed_base.scheme and parsed_base.netloc else ""
    has_next_ctx = "/_next/" in (base_url or "") or "/_next/" in text[:200000]
    chunks = []
    seen = set()

    candidates = []
    candidates.extend(JS_CHUNK_REGEX.findall(text))
    candidates.extend(JS_DYNAMIC_IMPORT_REGEX.findall(text))

    for raw in candidates:
        cand = str(raw or "").strip()
        if not cand or cand.startswith("//") or "${" in cand or "{" in cand or "}" in cand:
            continue
        low_cand = cand.lower()
        if low_cand.endswith(".map") or not low_cand.endswith((".js", ".mjs")):
            continue

        if cand.startswith("static/chunks/") and has_next_ctx and origin:
            full = f"{origin}/_next/{cand}"
        elif cand.startswith("_next/") and origin:
            full = f"{origin}/{cand}"
        else:
            full = urljoin(base_url, cand)

        parsed_full = urlparse(full)
        if parsed_full.scheme not in ("http", "https"):
            continue
        if not (parsed_full.path or "").lower().endswith((".js", ".mjs")):
            continue
        if target_domain and not is_same_domain(full, target_domain):
            continue
        if full not in seen:
            seen.add(full)
            chunks.append(full)
            if len(chunks) >= 30:
                break

    return chunks


def _extract_next_data(html_body: str, page_url: str, target_domain: str) -> tuple:
    """Parse Next.js __NEXT_DATA__ JSON for hidden routes and leaked server props secrets."""
    if not html_body or "__NEXT_DATA__" not in html_body:
        return [], []
    m = NEXT_DATA_REGEX.search(html_body)
    if not m:
        return [], []
    raw_json = m.group(1).strip()
    secrets = scan_secrets(raw_json, source=f"{page_url}#__NEXT_DATA__")
    routes = []
    try:
        data = json.loads(raw_json)
        if isinstance(data, dict):
            page = data.get("page")
            if isinstance(page, str) and page.startswith("/"):
                routes.append(urljoin(page_url, page))
            eps, _ = extract_js_routes(raw_json, page_url, target_domain)
            routes.extend(eps)
    except Exception:
        pass
    return list(dict.fromkeys(routes)), secrets


def extract_realtime_endpoints(text: str, page_url: str, target_domain: str = "") -> tuple:
    """Passively extract WebSocket (ws:// / wss://) and gRPC-Web endpoints from HTML/JS text."""
    ws_endpoints = []
    grpc_endpoints = []
    if not text:
        return ws_endpoints, grpc_endpoints

    parsed = urlparse(page_url)
    default_ws_scheme = "wss" if parsed.scheme == "https" else "ws"
    seen_ws = set()
    for m in WS_URL_REGEX.finditer(text):
        u = m.group(0).rstrip(".,;)\"'")
        host = urlparse(u).hostname or ""
        if target_domain and host and not is_same_domain(f"https://{host}/", target_domain):
            continue
        if u not in seen_ws:
            seen_ws.add(u)
            ws_endpoints.append(u)

    for m in WS_CTOR_REGEX.finditer(text):
        rel = m.group(1)
        if parsed.netloc:
            u = f"{default_ws_scheme}://{parsed.netloc}{rel}"
            if u not in seen_ws:
                seen_ws.add(u)
                ws_endpoints.append(u)

    seen_grpc = set()
    for m in GRPC_METHOD_REGEX.finditer(text):
        path = m.group(1)
        full = urljoin(page_url, path)
        if full not in seen_grpc:
            seen_grpc.add(full)
            grpc_endpoints.append(full)
    if not grpc_endpoints and GRPC_HINT_REGEX.search(text):
        # Record gRPC-Web client hint tied to this script/page
        marker = f"{page_url} (grpc-web client detected)"
        grpc_endpoints.append(marker)

    return ws_endpoints[:40], grpc_endpoints[:40]


def _analyze_script_and_map(js_url: str, dom: str, js_resp: dict = None, map_resp: dict = None, map_url: str = "") -> dict:
    """Parse already-fetched JS bundle and optional .js.map responses into extracted intel."""
    out = {
        "endpoints": [],
        "hosts": [],
        "secrets": [],
        "packages": {},
        "sourcemap": None,
        "websockets": [],
        "grpc_endpoints": [],
        "chunks": [],
        "vectors": [],
        "parameters": [],
        "object_ids": [],
    }
    if js_resp and js_resp.get("status") == 200:
        body = js_resp.get("body", "")
        eps, hosts = extract_js_routes(body, js_url, dom)
        out["endpoints"].extend(eps)
        out["hosts"].extend(hosts)
        for vec in extract_text_routes(body, js_url, target_domain=dom,
                                       source="js", max_routes=150):
            if vec.get("param"):
                out["vectors"].append(vec)
                if vec["param"] not in out["parameters"]:
                    out["parameters"].append(vec["param"])
        out["chunks"].extend(extract_js_chunk_urls(body, js_url, dom))
        ws_list, grpc_list = extract_realtime_endpoints(body, js_url, dom)
        out["websockets"].extend(ws_list)
        out["grpc_endpoints"].extend(grpc_list)
        out["secrets"] = scan_secrets(body, source=js_url)
        for pkg, ver in JS_LIB_VERSION_REGEX.findall(body):
            out["packages"][pkg.lower()] = ver

    if map_resp and map_resp.get("status") == 200:
        mbody = map_resp.get("body", "")
        if '"sources"' in mbody and '"mappings"' in mbody:
            try:
                data = json.loads(mbody)
                sources = data.get("sources", [])
                out["sourcemap"] = {
                    "url": map_url,
                    "sources_count": len(sources),
                    "sample_sources": sources[:10],
                }
                seen_sec = {(s["type"], s["evidence"]) for s in out["secrets"]}
                budget = 512 * 1024
                for idx, src_code in enumerate((data.get("sourcesContent") or [])[:30]):
                    if not isinstance(src_code, str) or budget <= 0:
                        continue
                    budget -= len(src_code)
                    src_name = sources[idx] if idx < len(sources) else f"chunk_{idx}"
                    for sec in scan_secrets(src_code, source=f"{map_url}:{src_name}"):
                        k = (sec["type"], sec["evidence"])
                        if k not in seen_sec:
                            seen_sec.add(k)
                            out["secrets"].append(sec)
                    map_eps, map_hosts = extract_js_routes(src_code, js_url, dom)
                    for ep in map_eps:
                        if ep not in out["endpoints"]:
                            out["endpoints"].append(ep)
                    for h in map_hosts:
                        if h not in out["hosts"]:
                            out["hosts"].append(h)
                    m_ws, m_grpc = extract_realtime_endpoints(src_code, js_url, dom)
                    for w in m_ws:
                        if w not in out["websockets"]:
                            out["websockets"].append(w)
                    for g in m_grpc:
                        if g not in out["grpc_endpoints"]:
                            out["grpc_endpoints"].append(g)
                sm_discovery = extract_sourcemap_discovery(mbody, js_url, target_domain=dom)
                for vec in sm_discovery["vectors"]:
                    out["vectors"].append(vec)
                    if vec.get("param") and vec["param"] not in out["parameters"]:
                        out["parameters"].append(vec["param"])
                for ep in sm_discovery["endpoints"]:
                    if ep not in out["endpoints"]:
                        out["endpoints"].append(ep)
                out["object_ids"].extend(sm_discovery["object_ids"])
            except Exception:
                pass
    return out


def _inspect_single_script(session: PersistentSession, js_url: str, target_domain: str = "") -> dict:
    """Fetch one JS bundle, extract endpoints/hosts/secrets/versions, and inspect .js.map sources."""
    dom = target_domain or (urlparse(js_url).hostname or "")
    js_resp = None
    map_resp = None
    map_url = ""
    try:
        js_resp = session.request("GET", js_url, follow_redirects=True)
    except ScanCancelled:
        raise
    except Exception:
        pass

    map_url = ""
    if js_resp and js_resp.get("body"):
        m_map = re.search(r"//#\s*sourceMappingURL=([^\s\"']+)",
                          js_resp["body"][-8192:])
        if m_map and not m_map.group(1).startswith("data:"):
            candidate = urljoin(js_url, m_map.group(1).strip())
            if is_same_domain(candidate, dom):
                map_url = candidate
    if not map_url and js_url.split("?")[0].lower().endswith((".js", ".mjs")):
        map_url = js_url.split("?")[0] + ".map"
    if map_url:
        try:
            map_resp = session.request("GET", map_url, follow_redirects=False)
        except ScanCancelled:
            raise
        except Exception:
            pass
    return _analyze_script_and_map(js_url, dom, js_resp=js_resp, map_resp=map_resp, map_url=map_url)


def _inspect_external_scripts(
    session: PersistentSession,
    script_urls: set,
    target_domain: str,
    discovered_endpoints: set,
    exposed_secrets: list = None,
    detected_packages: dict = None,
    discovered_hosts: set = None,
    discovered_websockets: set = None,
    discovered_grpc: set = None,
    discovered_params: set = None,
    parameterized_endpoints: set = None,
    lazy_chunks_out: set = None,
    max_scripts: int = 40,
    threads: int = 8,
    cancel_event=None,
    use_async: bool = False,
    discovery_collector=None,
) -> list:
    """Concurrently fetch in-scope external JS bundles (plus bounded Wave 2 lazy SPA chunks)
    to harvest API endpoints, hosts, secrets, library versions, and exposed .js.map files."""
    in_scope_scripts = [u for u in sorted(script_urls) if is_same_domain(u, target_domain)][:max_scripts]
    if not in_scope_scripts:
        return []

    exposed_sourcemaps = []
    seen_secret_keys = {(s["type"], s["evidence"]) for s in (exposed_secrets or [])}
    fetched_scripts = set(in_scope_scripts)
    wave2_chunks = []
    seen_wave2 = set()

    def _merge_script_result(js_url: str, res: dict, collect_chunks: bool = False):
        if not res:
            return
        for ep in res["endpoints"]:
            discovered_endpoints.add(ep)
            if urlparse(ep).query:
                if parameterized_endpoints is not None:
                    parameterized_endpoints.add(ep)
                if discovered_params is not None:
                    _extract_query_params(ep, discovered_params)
        if collect_chunks:
            for ch in res.get("chunks") or []:
                if ch not in fetched_scripts and ch not in seen_wave2 and is_same_domain(ch, target_domain):
                    seen_wave2.add(ch)
                    wave2_chunks.append(ch)
                    if lazy_chunks_out is not None:
                        lazy_chunks_out.add(ch)
        if discovered_hosts is not None:
            for h in res.get("hosts", []):
                discovered_hosts.add(h)
        if discovered_websockets is not None:
            for w in res.get("websockets", []):
                discovered_websockets.add(w)
        if discovered_grpc is not None:
            for g in res.get("grpc_endpoints", []):
                discovered_grpc.add(g)
        if detected_packages is not None:
            detected_packages.update(res["packages"])
        if exposed_secrets is not None:
            for sec in res["secrets"]:
                key = (sec["type"], sec["evidence"])
                if key not in seen_secret_keys:
                    seen_secret_keys.add(key)
                    exposed_secrets.append(sec)
                    print_warning(f"Hardcoded secret in JS: {sec['type']} ({sec['evidence']}) @ {sec.get('source', js_url)}")
        if discovery_collector is not None:
            for vec in res.get("vectors") or []:
                src = (vec.get("sources") or ["js"])[0]
                discovery_collector.add_vector(vec, source=src)
            for oid in res.get("object_ids") or []:
                discovery_collector.add_object_id(oid)
        if res["sourcemap"]:
            sm = res["sourcemap"]
            exposed_sourcemaps.append(sm)
            print_warning(f"Exposed SourceMap found: {sm['url']} ({sm['sources_count']} source files)")

    can_async = (
        bool(use_async)
        and not session.proxy_url
        and not session.http2_requested
        and session.reauth_callback is None
    )

    def _run_wave(batch_urls: list, collect_chunks: bool):
        if not batch_urls or (cancel_event is not None and cancel_event.is_set()):
            return
        if can_async:
            from core.async_http import run_async_batch

            concurrency = max(12, min(int(threads or 8) * 3, 48))
            js_specs = [{"method": "GET", "url": u, "follow_redirects": True} for u in batch_urls]
            js_resps = run_async_batch(
                js_specs,
                concurrency=concurrency,
                timeout=session.timeout,
                delay=session.delay,
                default_headers=session.default_headers,
                user_agent=session.user_agent,
                telemetry=session.telemetry,
                cancel_event=cancel_event,
            )
            map_entries = []
            for idx, js_url in enumerate(batch_urls):
                if js_url.split("?")[0].lower().endswith((".js", ".mjs")):
                    map_entries.append((idx, js_url.split("?")[0] + ".map"))
            map_by_idx = {}
            if map_entries and not (cancel_event is not None and cancel_event.is_set()):
                map_specs = [{"method": "GET", "url": murl, "follow_redirects": False} for _, murl in map_entries]
                map_resps = run_async_batch(
                    map_specs,
                    concurrency=concurrency,
                    timeout=session.timeout,
                    delay=session.delay,
                    default_headers=session.default_headers,
                    user_agent=session.user_agent,
                    telemetry=session.telemetry,
                    cancel_event=cancel_event,
                )
                for (idx, murl), mresp in zip(map_entries, map_resps):
                    map_by_idx[idx] = (murl, mresp)

            for idx, (js_url, jresp) in enumerate(zip(batch_urls, js_resps)):
                if cancel_event is not None and cancel_event.is_set():
                    break
                dom = target_domain or (urlparse(js_url).hostname or "")
                murl, mresp = map_by_idx.get(idx, ("", None))
                res = _analyze_script_and_map(js_url, dom, js_resp=jresp, map_resp=mresp, map_url=murl)
                _merge_script_result(js_url, res, collect_chunks=collect_chunks)
            return

        with ScanThreadPool(max_workers=min(threads, len(batch_urls)), cancel_event=cancel_event) as pool:
            futures = {pool.submit(_inspect_single_script, session, u, target_domain): u for u in batch_urls}
            for fut in as_completed(futures):
                if cancel_event is not None and cancel_event.is_set():
                    break
                js_url = futures[fut]
                try:
                    res = fut.result()
                except ScanCancelled:
                    break
                except Exception:
                    continue
                _merge_script_result(js_url, res, collect_chunks=collect_chunks)

    _run_wave(in_scope_scripts, collect_chunks=True)

    remaining_budget = max(0, min(15, int(max_scripts or 40) - len(in_scope_scripts)))
    if wave2_chunks and remaining_budget > 0:
        wave2_batch = wave2_chunks[:remaining_budget]
        print_info(f"Expanding {len(wave2_batch)} lazy-loaded SPA JS chunk(s) (Next.js/Vite/Webpack)...")
        _run_wave(wave2_batch, collect_chunks=False)

    return exposed_sourcemaps


def run_web_crawler(
    target_url: str,
    max_pages: int = 30,
    max_depth: int = 3,
    max_scripts: int = 40,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    exclude: list = None,
    threads: int = 15,
    mine_params: bool = True,
    cancel_event=None,
    use_async: bool = False,
):
    """
    Concurrent BFS crawler starting from target_url (+ robots.txt / sitemap.xml seeds),
    inspecting HTML, forms, external JS, SourceMaps, secrets, JS library versions,
    CSRF form hygiene, and hidden query parameters.
    """
    target_url = normalize_url(target_url)
    target_domain = urlparse(target_url).hostname

    print_info(
        f"Initiating Web Crawler on: {Colors.BOLD}{target_url}{Colors.RESET} "
        f"(Limit: {max_pages} pages, depth: {max_depth}, threads: {threads})"
    )

    discovered_endpoints = set()
    parameterized_endpoints = set()
    discovered_params = set()
    discovered_forms = []
    seen_form_keys = set()
    csrf_issues = []
    seen_csrf_actions = set()
    discovered_scripts = set()
    lazy_chunks_discovered = set()
    discovered_hosts = set()
    discovered_websockets = set()
    discovered_grpc = set()
    exposed_secrets = []
    seen_secret_keys = set()
    directory_listings = []
    seen_dir_listings = set()
    detected_packages = {}
    robots_seeds = []
    discovery = DiscoveryCollector(target_url, target_domain=target_domain, exclude=exclude)

    visited = set()
    queued = set()
    frontier = deque([(target_url, 0)])
    queued.add(target_url)
    lock = threading.Lock()

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=True,
                         cancel_event=cancel_event) as sess:
        # Seed from robots.txt & sitemap.xml
        robots_seeds = _seed_robots_and_sitemap(sess, target_url, target_domain, exclude)
        for seed in robots_seeds:
            if seed not in queued:
                queued.add(seed)
                frontier.append((seed, 1))
        if robots_seeds:
            print_info(f"Seeded {len(robots_seeds)} URL(s) from robots.txt / sitemap.xml.")

        def _fetch_page(item):
            url_item, depth = item
            if _is_excluded(url_item, exclude):
                return None
            try:
                resp = sess.request("GET", url_item, follow_redirects=True)
                return (url_item, depth, resp)
            except ScanCancelled:
                raise
            except Exception:
                return None

        def _process_page_result(depth: int, resp: dict):
            final_url = resp.get("url", "")
            if not is_same_domain(final_url, target_domain) or resp["status"] >= 400:
                return

            body = resp["body"]
            with lock:
                dl_m = _DIR_LISTING_RE.search(body[:4096])
                if dl_m:
                    norm_dl = final_url.rstrip("/") or final_url
                    if norm_dl not in seen_dir_listings:
                        seen_dir_listings.add(norm_dl)
                        title_txt = dl_m.group(1).strip()
                        directory_listings.append({"url": final_url, "title": title_txt})
                        print_warning(f"Open directory listing detected: '{title_txt}' @ {final_url}")

                for sec in scan_secrets(body, source=final_url):
                    key = (sec["type"], sec["evidence"])
                    if key not in seen_secret_keys:
                        seen_secret_keys.add(key)
                        exposed_secrets.append(sec)
                        print_warning(f"Hardcoded secret in page: {sec['type']} ({sec['evidence']}) @ {final_url}")

                for pkg, ver in JS_LIB_VERSION_REGEX.findall(body[:65536]):
                    detected_packages[pkg.lower()] = ver

                _extract_query_params(final_url, discovered_params)
                if urlparse(final_url).query:
                    parameterized_endpoints.add(final_url)
                    discovered_endpoints.add(final_url)

                extractor = LinkExtractor(final_url)
                try:
                    extractor.feed(body)
                except Exception:
                    pass

                for form in extractor.forms:
                    form_key = (form["action"], form["method"], tuple(i["name"] for i in form["inputs"]))
                    if form_key not in seen_form_keys:
                        seen_form_keys.add(form_key)
                        discovered_forms.append(form)
                        csrf = _audit_form_csrf(form)
                        if csrf and csrf["action"] not in seen_csrf_actions:
                            seen_csrf_actions.add(csrf["action"])
                            csrf_issues.append(csrf)
                    discovered_endpoints.add(form["action"])
                    discovery.add_form(form, source="crawl")
                    for inp in form["inputs"]:
                        discovered_params.add(inp["name"])

                next_routes, next_secrets = _extract_next_data(body, final_url, target_domain)
                for nr in next_routes:
                    discovered_endpoints.add(nr)
                    if urlparse(nr).query:
                        parameterized_endpoints.add(nr)
                    _extract_query_params(nr, discovered_params)
                for sec in next_secrets:
                    key = (sec["type"], sec["evidence"])
                    if key not in seen_secret_keys:
                        seen_secret_keys.add(key)
                        exposed_secrets.append(sec)
                        print_warning(f"Hardcoded secret in __NEXT_DATA__: {sec['type']} ({sec['evidence']}) @ {final_url}")

                for vec in extract_text_routes(body, final_url,
                                               target_domain=target_domain,
                                               source="js", max_routes=80):
                    if vec.get("param"):
                        discovery.add_vector(vec, source="js")
                    else:
                        discovery.add_url(vec["url"], source="js",
                                          method=vec.get("method", "GET"))
                js_eps, js_hosts = extract_js_routes(body, final_url, target_domain)
                for full_api_route in js_eps:
                    discovered_endpoints.add(full_api_route)
                    if urlparse(full_api_route).query:
                        parameterized_endpoints.add(full_api_route)
                    _extract_query_params(full_api_route, discovered_params)
                for h in js_hosts:
                    discovered_hosts.add(h)

                ws_list, grpc_list = extract_realtime_endpoints(body, final_url, target_domain)
                for w in ws_list:
                    discovered_websockets.add(w)
                for g in grpc_list:
                    discovered_grpc.add(g)

                for sc in extractor.scripts:
                    discovered_scripts.add(sc)
                for pre_sc in extractor.preloaded_scripts:
                    if is_same_domain(pre_sc, target_domain):
                        lazy_chunks_discovered.add(pre_sc)
                for chunk_u in extract_js_chunk_urls(body, final_url, target_domain):
                    if chunk_u not in discovered_scripts:
                        lazy_chunks_discovered.add(chunk_u)
                        discovered_scripts.add(chunk_u)

                for link in extractor.links:
                    link_clean = link.split("#")[0]
                    if not is_same_domain(link_clean, target_domain):
                        continue
                    if link_clean.lower().split("?")[0].endswith(STATIC_EXTENSIONS):
                        continue
                    if _is_excluded(link_clean, exclude):
                        continue

                    discovered_endpoints.add(link_clean)
                    discovery.add_url(link_clean, source="crawl")
                    _extract_query_params(link_clean, discovered_params)
                    if urlparse(link_clean).query:
                        parameterized_endpoints.add(link_clean)

                    if depth + 1 <= max_depth and link_clean not in visited and link_clean not in queued:
                        queued.add(link_clean)
                        frontier.append((link_clean, depth + 1))

        can_async = (
            bool(use_async)
            and not sess.proxy_url
            and not sess.http2_requested
            and sess.reauth_callback is None
        )
        crawl_mode = "async-h1" if can_async else "threaded-h1"

        if can_async:
            from core.async_http import run_async_batch

            wave_size = max(12, min(int(threads or 15) * 2, 40))
            while frontier and len(visited) < max_pages:
                if cancel_event is not None and cancel_event.is_set():
                    break
                batch = []
                while frontier and len(batch) < wave_size and len(visited) < max_pages:
                    u, d = frontier.popleft()
                    if u in visited or _is_excluded(u, exclude):
                        continue
                    visited.add(u)
                    batch.append((u, d))
                if not batch:
                    break
                specs = [{"method": "GET", "url": u, "follow_redirects": True} for u, _ in batch]
                resps = run_async_batch(
                    specs,
                    concurrency=min(wave_size, len(batch)),
                    timeout=sess.timeout,
                    delay=sess.delay,
                    default_headers=sess.default_headers,
                    user_agent=sess.user_agent,
                    telemetry=sess.telemetry,
                    cancel_event=cancel_event,
                )
                for (_, depth), resp in zip(batch, resps):
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    if resp and resp.get("status"):
                        _process_page_result(depth, resp)
        else:
            worker_count = max(1, min(threads, 10))
            with ScanThreadPool(max_workers=worker_count, cancel_event=cancel_event) as pool:
                while frontier and len(visited) < max_pages:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    batch = []
                    while frontier and len(batch) < worker_count and (len(visited) + len(batch)) < max_pages:
                        u, d = frontier.popleft()
                        if u in visited or _is_excluded(u, exclude):
                            continue
                        visited.add(u)
                        batch.append((u, d))
                    if not batch:
                        break

                    futures = [pool.submit(_fetch_page, item) for item in batch]
                    for fut in as_completed(futures):
                        if cancel_event is not None and cancel_event.is_set():
                            break
                        try:
                            result = fut.result()
                        except ScanCancelled:
                            break
                        if not result:
                            continue
                        _, depth, resp = result
                        _process_page_result(depth, resp)

        exposed_sourcemaps = _inspect_external_scripts(
            sess,
            discovered_scripts,
            target_domain,
            discovered_endpoints,
            exposed_secrets=exposed_secrets,
            detected_packages=detected_packages,
            discovered_hosts=discovered_hosts,
            discovered_websockets=discovered_websockets,
            discovered_grpc=discovered_grpc,
            discovered_params=discovered_params,
            parameterized_endpoints=parameterized_endpoints,
            lazy_chunks_out=lazy_chunks_discovered,
            max_scripts=max_scripts,
            threads=threads,
            cancel_event=cancel_event,
            use_async=can_async,
            discovery_collector=discovery,
        )
        for ch in lazy_chunks_discovered:
            discovered_scripts.add(ch)

    print_success(f"Crawling complete: Inspected {len(visited)} pages & {len(discovered_scripts)} JS references.")
    print_info(
        f"Discovered {len(discovered_endpoints)} endpoints, "
        f"{len(discovered_forms)} forms & {len(discovered_params)} parameters."
    )

    table_rows = []
    for ep in sorted(discovered_endpoints)[:15]:
        table_rows.append([ep[:68] + ("..." if len(ep) > 68 else "")])

    if table_rows:
        print_table(["Sample Discovered Endpoints / Routes"], table_rows)

    # Parameter mining on target_url plus up to 2 discovered non-parameterized internal endpoints
    mined_discovered = []
    if mine_params and not (cancel_event is not None and cancel_event.is_set()):
        mine_targets = [target_url]
        for ep in sorted(discovered_endpoints):
            if len(mine_targets) >= 3:
                break
            p_ep = urlparse(ep)
            if p_ep.query or p_ep.path in ("", "/"):
                continue
            if is_same_domain(ep, target_domain) and not _is_excluded(ep, exclude) and ep not in mine_targets:
                mine_targets.append(ep)
        try:
            with managed_session(session, timeout=timeout, proxy_url=proxy, cancel_event=cancel_event) as msess:
                for m_url in mine_targets:
                    if cancel_event is not None and cancel_event.is_set():
                        break
                    m_res = mine_parameters(m_url, session=msess, timeout=timeout, threads=threads,
                                            cancel_event=cancel_event)
                    for item in m_res.get("discovered", []):
                        mined_discovered.append(item)
                        discovered_params.add(item["param"])
                        sep = "&" if urlparse(m_url).query else "?"
                        parameterized_endpoints.add(f"{m_url}{sep}{item['param']}=1")
        except ScanCancelled:
            pass
        except Exception as e:
            print_warning(f"Parameter mining skipped: {e}")

    if discovered_params:
        print_info(f"Parameters identified for DAST testing: {Colors.CYAN}{', '.join(sorted(discovered_params))}{Colors.RESET}")

    insecure_ws = (
        sorted(w for w in discovered_websockets if w.lower().startswith("ws://"))
        if urlparse(target_url).scheme == "https"
        else []
    )
    if discovered_websockets or discovered_grpc:
        print_info(
            f"Realtime/RPC endpoints discovered: {len(discovered_websockets)} WebSocket(s), "
            f"{len(discovered_grpc)} gRPC-Web service(s)."
        )

    discovery_result = discovery.finalize()
    return {
        "pages_visited": len(visited),
        "robots_sitemap_seeds": len(robots_seeds),
        "mode": crawl_mode,
        "total_endpoints": len(discovered_endpoints),
        "endpoints": sorted(discovered_endpoints),
        "parameterized_endpoints": sorted(parameterized_endpoints),
        "parameters": sorted(discovered_params),
        "forms": discovered_forms,
        "csrf_issues": csrf_issues,
        "scripts": sorted(discovered_scripts),
        "lazy_chunks_discovered": len(lazy_chunks_discovered),
        "discovered_hosts": sorted(discovered_hosts),
        "websocket_endpoints": sorted(discovered_websockets),
        "insecure_websockets": insecure_ws,
        "grpc_endpoints": sorted(discovered_grpc),
        "detected_packages": detected_packages,
        "exposed_sourcemaps": exposed_sourcemaps,
        "exposed_secrets": exposed_secrets,
        "directory_listings": directory_listings,
        "mined_parameters": mined_discovered,
        # Aggressive discovery layer (core.discovery): scored, deduped
        # vectors with per-source stats (crawl/js/sourcemap) for the
        # coordinator to merge with openapi/graphql/har/burp/auth-crawl.
        "discovery": discovery_result,
        "discovery_stats": discovery_result["discovery_stats"],
        "discovery_vectors": discovery_result["api_vectors"],
        "object_ids": discovery_result["object_ids"],
    }
