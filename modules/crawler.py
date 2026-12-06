"""
Web Spider & Crawler Module.
Parses HTML, forms (<input>, <textarea>, <select>), and external JavaScript bundles
to discover internal endpoints, query parameters, forms, and exposed SourceMaps (.js.map).
"""

import re
import json
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, parse_qs

from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, managed_session, normalize_url
from core.secrets import scan_secrets
from core.ui import print_info, print_success, print_warning, print_table, Colors
from modules.param_miner import mine_parameters

JS_ENDPOINT_REGEX = re.compile(
    r"""(?i)["']((?:/api/|/v[0-9]+/|/graphql|/rest/|/auth/|/[a-zA-Z0-9_\-\.]+\.(?:json|php|action|do|jsp|asp|aspx))[a-zA-Z0-9_\-\./\?&=]*)["']"""
)
STATIC_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".ico", ".woff", ".woff2", ".ttf", ".pdf", ".mp4", ".webp")


class LinkExtractor(HTMLParser):
    """Extracts internal links, form inputs/textareas/selects, and script sources from HTML."""

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.links = set()
        self.forms = []
        self.scripts = set()
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        attrs_dict = dict(attrs)

        if tag in ("a", "link") and attrs_dict.get("href"):
            self.links.add(urljoin(self.base_url, attrs_dict["href"]))

        elif tag == "iframe" and attrs_dict.get("src"):
            self.links.add(urljoin(self.base_url, attrs_dict["src"]))

        elif tag == "form":
            action = urljoin(self.base_url, attrs_dict.get("action", "") or "")
            method = attrs_dict.get("method", "GET").upper()
            self._current_form = {"action": action, "method": method, "inputs": []}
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


def _inspect_external_scripts(
    session: PersistentSession,
    script_urls: set,
    target_domain: str,
    discovered_endpoints: set,
    exposed_secrets: list = None,
    max_scripts: int = 15,
) -> list:
    """Fetch in-scope external JS bundles to harvest API endpoints, scan for hardcoded
    secrets, and check exposed .js.map files."""
    exposed_sourcemaps = []
    inspected = 0
    seen_secret_keys = {(s["type"], s["evidence"]) for s in (exposed_secrets or [])}

    for js_url in sorted(script_urls):
        if inspected >= max_scripts:
            break
        if not is_same_domain(js_url, target_domain):
            continue
        inspected += 1

        try:
            resp = session.request("GET", js_url, follow_redirects=True)
            if resp["status"] == 200:
                for jm in JS_ENDPOINT_REGEX.findall(resp["body"]):
                    discovered_endpoints.add(urljoin(js_url, jm))
                if exposed_secrets is not None:
                    for sec in scan_secrets(resp["body"], source=js_url):
                        key = (sec["type"], sec["evidence"])
                        if key not in seen_secret_keys:
                            seen_secret_keys.add(key)
                            exposed_secrets.append(sec)
                            print_warning(f"Hardcoded secret in JS: {sec['type']} ({sec['evidence']}) @ {js_url}")
        except Exception:
            pass

        # Check if corresponding SourceMap (.js.map) is publicly exposed
        if js_url.split("?")[0].endswith(".js"):
            map_url = js_url.split("?")[0] + ".map"
            try:
                m_resp = session.request("GET", map_url, follow_redirects=False)
                if m_resp["status"] == 200 and '"sources"' in m_resp["body"] and '"mappings"' in m_resp["body"]:
                    data = json.loads(m_resp["body"])
                    sources = data.get("sources", [])
                    exposed_sourcemaps.append({
                        "url": map_url,
                        "sources_count": len(sources),
                        "sample_sources": sources[:10],
                    })
                    print_warning(f"Exposed SourceMap found: {map_url} ({len(sources)} source files)")
            except Exception:
                pass

    return exposed_sourcemaps


def _is_excluded(url: str, exclude: list) -> bool:
    """True if url path/URL matches any --exclude glob (keeps crawler out of logout etc.)."""
    if not exclude:
        return False
    import fnmatch
    path = urlparse(url).path or "/"
    for pat in exclude:
        if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(url, pat) or pat.strip("/*") in path:
            return True
    return False


def run_web_crawler(
    target_url: str,
    max_pages: int = 30,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    exclude: list = None,
    threads: int = 15,
    mine_params: bool = True,
):
    """
    Crawl internal pages starting from target_url, follow initial redirects,
    inspect external JS files and SourceMaps, and extract endpoints, forms, and parameters.
    Links matching any `exclude` glob (e.g. /logout, /admin/delete*) are never requested.
    """
    target_url = normalize_url(target_url)
    target_domain = urlparse(target_url).hostname

    print_info(f"Initiating Web Crawler on: {Colors.BOLD}{target_url}{Colors.RESET} (Limit: {max_pages} pages)")

    queue = [target_url]
    visited = set()

    discovered_endpoints = set()
    parameterized_endpoints = set()
    discovered_params = set()
    discovered_forms = []
    seen_form_keys = set()
    discovered_scripts = set()
    exposed_secrets = []
    seen_secret_keys = set()

    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=True) as sess:
        while queue and len(visited) < max_pages:
            current_url = queue.pop(0)
            if _is_excluded(current_url, exclude):
                continue
            if current_url in visited:
                continue
            visited.add(current_url)

            try:
                resp = sess.request("GET", current_url, follow_redirects=True)
                final_url = resp.get("url", current_url)
                if not is_same_domain(final_url, target_domain):
                    continue
                if resp["status"] >= 400:
                    continue

                body = resp["body"]
                # Scan inline page content for hardcoded secrets.
                for sec in scan_secrets(body, source=final_url):
                    key = (sec["type"], sec["evidence"])
                    if key not in seen_secret_keys:
                        seen_secret_keys.add(key)
                        exposed_secrets.append(sec)
                        print_warning(f"Hardcoded secret in page: {sec['type']} ({sec['evidence']}) @ {final_url}")
                _extract_query_params(final_url, discovered_params)
                if urlparse(final_url).query:
                    parameterized_endpoints.add(final_url)
                    discovered_endpoints.add(final_url)

                extractor = LinkExtractor(final_url)
                extractor.feed(body)

                for form in extractor.forms:
                    form_key = (form["action"], form["method"], tuple(i["name"] for i in form["inputs"]))
                    if form_key not in seen_form_keys:
                        seen_form_keys.add(form_key)
                        discovered_forms.append(form)
                    discovered_endpoints.add(form["action"])
                    for inp in form["inputs"]:
                        discovered_params.add(inp["name"])

                for jm in JS_ENDPOINT_REGEX.findall(body):
                    full_api_route = urljoin(final_url, jm)
                    discovered_endpoints.add(full_api_route)
                    if urlparse(full_api_route).query:
                        parameterized_endpoints.add(full_api_route)
                    _extract_query_params(full_api_route, discovered_params)

                for sc in extractor.scripts:
                    discovered_scripts.add(sc)

                for link in extractor.links:
                    link_clean = link.split("#")[0]
                    if not is_same_domain(link_clean, target_domain):
                        continue
                    if link_clean.lower().split("?")[0].endswith(STATIC_EXTENSIONS):
                        continue
                    if _is_excluded(link_clean, exclude):
                        continue

                    discovered_endpoints.add(link_clean)
                    _extract_query_params(link_clean, discovered_params)
                    if urlparse(link_clean).query:
                        parameterized_endpoints.add(link_clean)

                    if link_clean not in visited and link_clean not in queue:
                        queue.append(link_clean)

            except Exception:
                pass

        exposed_sourcemaps = _inspect_external_scripts(
            sess, discovered_scripts, target_domain, discovered_endpoints, exposed_secrets
        )

    print_success(f"Crawling complete: Inspected {len(visited)} pages & {len(discovered_scripts)} JS references.")
    print_info(
        f"Discovered {len(discovered_endpoints)} endpoints, "
        f"{len(discovered_forms)} forms & {len(discovered_params)} parameters."
    )

    table_rows = []
    for ep in sorted(discovered_endpoints)[:15]:
        table_rows.append([ep[:68] + ("..." if len(ep) > 68 else "")])

    if table_rows:
        print("\n")
        print_table(["Sample Discovered Endpoints / Routes"], table_rows)

    # Parameter mining: discover hidden params and merge them for DAST.
    mined = {"discovered": [], "parameters": []}
    if mine_params:
        try:
            with managed_session(session, timeout=timeout, proxy_url=proxy) as msess:
                mined = mine_parameters(target_url, session=msess, timeout=timeout, threads=threads)
            for p in mined.get("parameters", []):
                discovered_params.add(p)
        except Exception as e:
            print_warning(f"Parameter mining skipped: {e}")

    if discovered_params:
        print_info(f"Parameters identified for DAST testing: {Colors.CYAN}{', '.join(sorted(discovered_params))}{Colors.RESET}")

    return {
        "pages_visited": len(visited),
        "total_endpoints": len(discovered_endpoints),
        "endpoints": sorted(discovered_endpoints),
        "parameterized_endpoints": sorted(parameterized_endpoints),
        "parameters": sorted(discovered_params),
        "forms": discovered_forms,
        "scripts": sorted(discovered_scripts),
        "exposed_sourcemaps": exposed_sourcemaps,
        "exposed_secrets": exposed_secrets,
        "mined_parameters": mined.get("discovered", []),
    }
