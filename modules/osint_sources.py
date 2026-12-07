"""
Passive OSINT sources for subdomain & URL discovery (no API key required).

Sources: Wayback Machine (web.archive.org), AlienVault OTX, HackerTarget, and RapidDNS.
Routed through PersistentSession so --proxy, timeout, and cooperative cancellation apply.
"""

import re
import json
import urllib.parse
from urllib.parse import urlparse, parse_qs
from concurrent.futures import as_completed

from core.config import VERSION
from core.concurrency import ScanThreadPool
from core.http_client import PersistentSession
from core.ui import print_info, print_warning


def _http_get(url: str, timeout: float = 12.0, proxy: str = None, cancel_event=None) -> str:
    with PersistentSession(
        timeout=timeout,
        proxy_url=proxy,
        user_agent=f"WebSentinel/{VERSION}",
        max_retries=1,
        use_cookie_jar=False,
        cancel_event=cancel_event,
    ) as sess:
        resp = sess.request("GET", url, headers={"Accept": "*/*"}, follow_redirects=True)
        if resp["status"] != 200:
            return ""
        return resp["body"]


def _in_scope(host: str, domain: str) -> bool:
    host = (host or "").strip().lower().rstrip(".")
    domain = (domain or "").strip().lower().rstrip(".")
    if not host or "*" in host:
        return False
    return host == domain or host.endswith("." + domain)


def from_hackertarget(domain: str, timeout: float = 12.0, proxy: str = None, cancel_event=None) -> set:
    """HackerTarget hostsearch: 'sub.domain,ip' lines."""
    subs = set()
    try:
        body = _http_get(f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}",
                         timeout, proxy=proxy, cancel_event=cancel_event)
        if body and "API count exceeded" not in body and "error" not in body.lower():
            for line in body.splitlines():
                host = line.split(",")[0].strip().lower()
                if _in_scope(host, domain):
                    subs.add(host)
    except Exception as exc:
        print_warning(f"HackerTarget lookup gagal: {exc}")
    return subs


def from_otx(domain: str, timeout: float = 12.0, proxy: str = None, cancel_event=None) -> set:
    """AlienVault OTX passive DNS."""
    subs = set()
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns"
        body = _http_get(url, timeout, proxy=proxy, cancel_event=cancel_event)
        if body:
            data = json.loads(body)
            for rec in data.get("passive_dns", []):
                host = str(rec.get("hostname", "")).strip().lower()
                if _in_scope(host, domain):
                    subs.add(host)
    except Exception as exc:
        print_warning(f"OTX lookup gagal: {exc}")
    return subs


def from_rapiddns(domain: str, timeout: float = 12.0, proxy: str = None, cancel_event=None) -> set:
    """RapidDNS subdomain scrape (HTML table of hostnames)."""
    subs = set()
    try:
        body = _http_get(f"https://rapiddns.io/subdomain/{urllib.parse.quote(domain)}?full=1",
                         timeout, proxy=proxy, cancel_event=cancel_event)
        if body:
            for host in re.findall(r"<td>\s*([a-zA-Z0-9_.\-]+\." + re.escape(domain) + r")\s*</td>", body, re.I):
                host = host.strip().lower()
                if _in_scope(host, domain):
                    subs.add(host)
    except Exception as exc:
        print_warning(f"RapidDNS lookup gagal: {exc}")
    return subs


def from_wayback(domain: str, timeout: float = 15.0, max_urls: int = 5000, proxy: str = None, cancel_event=None):
    """Wayback Machine CDX: returns (subdomains, historical_urls)."""
    subs = set()
    urls = []
    seen_shapes = set()
    try:
        cdx = (
            "https://web.archive.org/cdx/search/cdx"
            f"?url=*.{urllib.parse.quote(domain)}/*&output=json&fl=original&collapse=urlkey&limit={max_urls}"
        )
        body = _http_get(cdx, timeout, proxy=proxy, cancel_event=cancel_event)
        if body:
            rows = json.loads(body)
            for row in rows[1:] if rows and isinstance(rows[0], list) else []:
                raw = row[0] if row else ""
                parsed = urlparse(raw)
                host = (parsed.hostname or "").lower()
                if not _in_scope(host, domain):
                    continue
                subs.add(host)
                params = tuple(sorted(parse_qs(parsed.query).keys()))
                shape = (host, parsed.path, params)
                if params and shape not in seen_shapes:
                    seen_shapes.add(shape)
                    urls.append(raw)
    except Exception as exc:
        print_warning(f"Wayback lookup gagal: {exc}")
    return subs, urls


def gather_passive(domain: str, timeout: float = 12.0, include_wayback: bool = True,
                   proxy: str = None, cancel_event=None) -> dict:
    """Run every passive source concurrently. Returns {'subdomains': set, 'urls': list}."""
    print_info("Mengumpulkan intel pasif (HackerTarget, OTX, RapidDNS, Wayback)...")
    subdomains = set()
    urls = []

    tasks = {
        "hackertarget": lambda: from_hackertarget(domain, timeout, proxy=proxy, cancel_event=cancel_event),
        "otx": lambda: from_otx(domain, timeout, proxy=proxy, cancel_event=cancel_event),
        "rapiddns": lambda: from_rapiddns(domain, timeout, proxy=proxy, cancel_event=cancel_event),
    }
    if include_wayback:
        tasks["wayback"] = lambda: from_wayback(domain, timeout + 3, proxy=proxy, cancel_event=cancel_event)

    with ScanThreadPool(max_workers=len(tasks), cancel_event=cancel_event) as ex:
        futures = {ex.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                res = fut.result()
                if res is None:
                    continue
            except Exception:
                continue
            if name == "wayback":
                w_subs, w_urls = res
                subdomains |= w_subs
                urls.extend(w_urls)
            else:
                subdomains |= res

    return {"subdomains": subdomains, "urls": urls}
