"""
Passive OSINT sources for subdomain & URL discovery (no API key required).

Sources: Certificate Transparency (crt.sh, handled in subdomains.py), Wayback Machine
(web.archive.org), AlienVault OTX, HackerTarget, and RapidDNS. Every fetch is best-effort
and isolated: a slow or failing source never blocks the others or raises into the pipeline.

Wayback also yields historical URLs, which feed parameter discovery for the DAST module.
"""

import ssl
import json
import urllib.parse
import urllib.request
from urllib.parse import urlparse, parse_qs
from concurrent.futures import ThreadPoolExecutor, as_completed

from core.config import VERSION
from core.ui import print_info, print_warning

_UA = {"User-Agent": f"WebSentinel/{VERSION}", "Accept": "*/*"}


def _ssl_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http_get(url: str, timeout: float = 12.0) -> str:
    req = urllib.request.Request(url, headers=_UA)
    with urllib.request.urlopen(req, timeout=timeout, context=_ssl_ctx()) as resp:
        if resp.status != 200:
            return ""
        return resp.read().decode("utf-8", errors="ignore")


def _in_scope(host: str, domain: str) -> bool:
    host = (host or "").strip().lower().rstrip(".")
    domain = (domain or "").strip().lower().rstrip(".")
    if not host or "*" in host:
        return False
    return host == domain or host.endswith("." + domain)


def from_hackertarget(domain: str, timeout: float = 12.0) -> set:
    """HackerTarget hostsearch: 'sub.domain,ip' lines."""
    subs = set()
    try:
        body = _http_get(f"https://api.hackertarget.com/hostsearch/?q={urllib.parse.quote(domain)}", timeout)
        if body and "API count exceeded" not in body and "error" not in body.lower():
            for line in body.splitlines():
                host = line.split(",")[0].strip().lower()
                if _in_scope(host, domain):
                    subs.add(host)
    except Exception as exc:
        print_warning(f"HackerTarget lookup gagal: {exc}")
    return subs


def from_otx(domain: str, timeout: float = 12.0) -> set:
    """AlienVault OTX passive DNS."""
    subs = set()
    try:
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{urllib.parse.quote(domain)}/passive_dns"
        body = _http_get(url, timeout)
        if body:
            data = json.loads(body)
            for rec in data.get("passive_dns", []):
                host = str(rec.get("hostname", "")).strip().lower()
                if _in_scope(host, domain):
                    subs.add(host)
    except Exception as exc:
        print_warning(f"OTX lookup gagal: {exc}")
    return subs


def from_rapiddns(domain: str, timeout: float = 12.0) -> set:
    """RapidDNS subdomain scrape (HTML table of hostnames)."""
    import re
    subs = set()
    try:
        body = _http_get(f"https://rapiddns.io/subdomain/{urllib.parse.quote(domain)}?full=1", timeout)
        if body:
            for host in re.findall(r"<td>\s*([a-zA-Z0-9_.\-]+\." + re.escape(domain) + r")\s*</td>", body, re.I):
                host = host.strip().lower()
                if _in_scope(host, domain):
                    subs.add(host)
    except Exception as exc:
        print_warning(f"RapidDNS lookup gagal: {exc}")
    return subs


def from_wayback(domain: str, timeout: float = 15.0, max_urls: int = 5000):
    """Wayback Machine CDX: returns (subdomains, historical_urls).

    Historical URLs are deduplicated by path+param shape so the DAST module gets fresh
    parameter vectors without replaying thousands of near-identical archived hits."""
    subs = set()
    urls = []
    seen_shapes = set()
    try:
        cdx = (
            "https://web.archive.org/cdx/search/cdx"
            f"?url=*.{urllib.parse.quote(domain)}/*&output=json&fl=original&collapse=urlkey&limit={max_urls}"
        )
        body = _http_get(cdx, timeout)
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


def gather_passive(domain: str, timeout: float = 12.0, include_wayback: bool = True) -> dict:
    """Run every passive source concurrently. Returns {'subdomains': set, 'urls': list}."""
    print_info("Mengumpulkan intel pasif (HackerTarget, OTX, RapidDNS, Wayback)...")
    subdomains = set()
    urls = []

    tasks = {
        "hackertarget": lambda: from_hackertarget(domain, timeout),
        "otx": lambda: from_otx(domain, timeout),
        "rapiddns": lambda: from_rapiddns(domain, timeout),
    }
    if include_wayback:
        tasks["wayback"] = lambda: from_wayback(domain, timeout + 3)

    with ThreadPoolExecutor(max_workers=len(tasks)) as ex:
        futures = {ex.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            try:
                res = fut.result()
            except Exception:
                continue
            if name == "wayback":
                w_subs, w_urls = res
                subdomains |= w_subs
                urls.extend(w_urls)
            else:
                subdomains |= res

    return {"subdomains": subdomains, "urls": urls}
