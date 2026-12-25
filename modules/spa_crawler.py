"""
Optional Headless SPA Crawler Adapter (Playwright) + Static DOM Sink Hygiene Scanner.

When `pip install 'web-sentinel[browser]'` (Playwright) is installed and `--spa` is enabled,
renders modern React/Vue/Angular/Next.js SPAs, intercepts background XHR/Fetch API calls,
harvests dynamically rendered routes/forms, and audits client-side DOM sink hygiene.
Degrades gracefully to a helpful hint when Playwright is not installed.
"""

import re
import json
from urllib.parse import urlparse, urljoin

from core.capabilities import detect_capabilities
from core.discovery import DiscoveryCollector, extract_text_routes
from core.scope import is_excluded
from core.ui import print_info, print_success, print_warning

# High-signal patterns where untrusted browser location/URL sources flow into risky DOM sinks
DOM_SINK_PATTERNS = [
    (
        "Risky DOM Sink (innerHTML with URL Source)",
        re.compile(r"\.innerHTML\s*=\s*[^\n;]{0,80}(?:location\.(?:search|hash|href)|URLSearchParams)", re.I),
        "MEDIUM",
    ),
    (
        "Risky DOM Sink (document.write with URL Source)",
        re.compile(r"document\.write(?:ln)?\s*\([^\n;]{0,80}(?:location\.(?:search|hash|href)|document\.referrer)", re.I),
        "MEDIUM",
    ),
    (
        "Risky Dynamic Evaluation (eval/Function with URL Source)",
        re.compile(r"\b(?:eval|new\s+Function)\s*\([^\n;]{0,80}(?:location\.(?:search|hash|href)|URLSearchParams)", re.I),
        "HIGH",
    ),
    (
        "React dangerouslySetInnerHTML with Dynamic Input",
        re.compile(r"dangerouslySetInnerHTML\s*:\s*\{\s*__html\s*:\s*[^\n\}]{0,80}(?:location|searchParams|query|params)", re.I),
        "MEDIUM",
    ),
]


def scan_dom_sinks(script_text: str, source: str = "") -> list:
    """Passively scan JavaScript or HTML inline script text for risky DOM source-to-sink patterns."""
    if not script_text:
        return []
    findings = []
    seen = set()
    for name, rx, sev in DOM_SINK_PATTERNS:
        m = rx.search(script_text)
        if m:
            snippet = m.group(0).strip().replace("\n", " ")[:120]
            key = (name, source)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "name": name,
                "severity": sev,
                "url": source or "-",
                "confidence": "likely",
                "evidence": f"Matched risky DOM sink pattern: `{snippet}`",
            })
    return findings


def _extract_json_vectors_from_intercept(url: str, method: str, post_data: str) -> list:
    """Turn an intercepted JSON Fetch/XHR request into structured DAST API vectors."""
    if method.upper() not in ("POST", "PUT", "PATCH") or not post_data:
        return []
    try:
        obj = json.loads(post_data)
    except Exception:
        return []
    if not isinstance(obj, dict):
        return []
    vectors = []
    for key in list(obj.keys())[:15]:
        vectors.append({
            "method": method.upper(),
            "url": url,
            "param": key,
            "sibling_fields": obj,
            "content_type": "json",
        })
    return vectors


def run_spa_crawler(
    target_url: str,
    max_pages: int = 12,
    headers: dict = None,
    proxy: str = None,
    exclude: list = None,
    timeout: float = 15.0,
    browser_runner=None,
) -> dict:
    """Render SPA routes via optional Playwright (`web-sentinel[browser]`) or custom test runner.

    `browser_runner(target_url, max_pages, headers, proxy, timeout)` may be injected in tests
    returning `{"pages": [{"url", "html", "links"}], "requests": [{"url", "method", "post_data"}]}`.
    """
    target_domain = (urlparse(target_url).hostname or "").lower()

    if browser_runner is None:
        caps = detect_capabilities()
        if not caps.get("browser_spa"):
            print_warning(
                "SPA headless mode (--spa) memerlukan optional extra Playwright. "
                "Pasang dengan: pip install 'web-sentinel[browser]' && playwright install chromium"
            )
            return {
                "available": False,
                "pages_rendered": 0,
                "endpoints": [],
                "api_vectors": [],
                "findings": [],
                "discovery": {},
                "discovery_stats": {},
                "parameters": [],
                "object_ids": [],
            }

        def _playwright_runner(url, limit, hdrs, prx, tout):
            from playwright.sync_api import sync_playwright

            pages_out = []
            reqs_out = []
            visited = set()
            queue = [url]

            with sync_playwright() as p:
                launch_kw = {"headless": True}
                if prx:
                    launch_kw["proxy"] = {"server": prx}
                browser = p.chromium.launch(**launch_kw)
                ctx_kw = {"ignore_https_errors": True}
                if hdrs:
                    ctx_kw["extra_http_headers"] = dict(hdrs)
                context = browser.new_context(**ctx_kw)
                page = context.new_page()
                page.set_default_timeout(int(tout * 1000))

                def _on_request(req):
                    if req.resource_type in ("xhr", "fetch"):
                        reqs_out.append({
                            "url": req.url,
                            "method": req.method,
                            "post_data": req.post_data or "",
                        })

                page.on("request", _on_request)

                while queue and len(visited) < limit:
                    cur = queue.pop(0)
                    if cur in visited or is_excluded(cur, exclude):
                        continue
                    visited.add(cur)
                    try:
                        page.goto(cur, wait_until="networkidle")
                        html = page.content()
                        hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
                        pages_out.append({"url": page.url, "html": html, "links": hrefs})
                        for h in hrefs:
                            clean = str(h).split("#")[0]
                            ph = (urlparse(clean).hostname or "").lower()
                            if (ph == target_domain or ph.endswith("." + target_domain)) and clean not in visited:
                                if not is_excluded(clean, exclude):
                                    queue.append(clean)
                    except Exception:
                        continue

                browser.close()
            return {"pages": pages_out, "requests": reqs_out}

        browser_runner = _playwright_runner

    print_info(f"Running Headless SPA Crawler on: {target_url} (limit: {max_pages} pages)")
    try:
        captured = browser_runner(target_url, max_pages, headers, proxy, timeout)
    except Exception as exc:
        print_warning(f"SPA crawler gagal dijalankan: {exc}")
        return {"available": True, "error": str(exc), "pages_rendered": 0, "endpoints": [], "api_vectors": [], "findings": []}

    endpoints = set()
    api_vectors = []
    findings = []
    discovery = DiscoveryCollector(target_url, target_domain=target_domain or None,
                                   exclude=exclude)

    for pg in captured.get("pages") or []:
        p_url = pg.get("url", target_url)
        endpoints.add(p_url)
        discovery.add_url(p_url, source="spa")
        findings.extend(scan_dom_sinks(pg.get("html", ""), source=p_url))
        for vec in extract_text_routes(pg.get("html", ""), p_url,
                                       target_domain=target_domain,
                                       source="spa", max_routes=80):
            if vec.get("param"):
                discovery.add_vector(vec, source="spa")
            else:
                discovery.add_url(vec["url"], source="spa",
                                  method=vec.get("method", "GET"))
        for link in pg.get("links") or []:
            full = urljoin(p_url, str(link)).split("#")[0]
            ph = (urlparse(full).hostname or "").lower()
            if (ph == target_domain or ph.endswith("." + target_domain)) and not is_excluded(full, exclude):
                endpoints.add(full)
                discovery.add_url(full, source="spa")

    for req in captured.get("requests") or []:
        r_url = req.get("url", "")
        ph = (urlparse(r_url).hostname or "").lower()
        if not (ph == target_domain or ph.endswith("." + target_domain)) or is_excluded(r_url, exclude):
            continue
        endpoints.add(r_url)
        discovery.add_url(r_url, source="spa",
                          method=str(req.get("method", "GET")).upper())
        for vec in _extract_json_vectors_from_intercept(r_url, req.get("method", "GET"), req.get("post_data", "")):
            api_vectors.append(vec)
            discovery.add_vector(vec, source="spa")

    print_success(
        f"SPA crawl complete: {len(captured.get('pages') or [])} pages rendered, "
        f"{len(endpoints)} routes/XHR endpoints, {len(api_vectors)} JSON vectors, {len(findings)} DOM sink finding(s)."
    )
    discovery_result = discovery.finalize()
    return {
        "available": True,
        "pages_rendered": len(captured.get("pages") or []),
        "endpoints": sorted(endpoints),
        "api_vectors": api_vectors[:50],
        "findings": findings,
        "discovery": discovery_result,
        "discovery_stats": discovery_result["discovery_stats"],
        "discovery_vectors": discovery_result["api_vectors"],
        "parameters": discovery_result["parameters"],
        "object_ids": discovery_result["object_ids"],
    }
