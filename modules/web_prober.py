"""Live Subdomain HTTP Prober & Bug Bounty Priority Scorer (httpx-equivalent).

Probes discovered subdomains for live HTTP/HTTPS services, extracts status codes,
page titles, server banners, technologies, redirects, and content lengths, then
ranks high-value targets (staging, dev, api, admin, internal, auth walls) first.
"""

import html
import re
from concurrent.futures import as_completed
from typing import List, Tuple
from urllib.parse import urlparse

from core.concurrency import ScanCancelled, ScanThreadPool
from core.config import DEFAULT_TIMEOUT
from core.http_client import PersistentSession, managed_session
from core.ui import Colors, LiveProgress, print_info, print_success, print_table
from modules.headers_tech import TECH_SIGNATURES

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)

_HIGH_VALUE_HOST_TOKENS = (
    "admin", "adm", "staging", "stg", "stage", "dev", "uat", "qa", "sandbox",
    "internal", "intranet", "api", "graphql", "swagger", "auth", "sso", "oauth",
    "jenkins", "gitlab", "gitea", "grafana", "kibana", "jira", "confluence",
    "vault", "consul", "sonar", "harbor", "portal", "dashboard", "billing",
    "pay", "upload", "debug", "test", "beta", "preview", "panel", "cms", "corp",
)
_LOW_VALUE_HOST_TOKENS = (
    "autodiscover", "spf", "dkim", "dmarc", "bounce", "mx", "ns1", "ns2",
    "static", "assets", "media", "cdn",
)
_HIGH_VALUE_TECH = {
    "Spring Boot", "Laravel", "Django", "FastAPI / Starlette", "WordPress",
    "PHP", "IIS / ASP.NET",
}


def extract_html_title(body: str) -> str:
    """Extract normalized HTML <title> text, truncated cleanly."""
    if not body:
        return ""
    m = _TITLE_RE.search(body[:32768])
    if not m:
        return ""
    title = html.unescape(re.sub(r"\s+", " ", m.group(1))).strip()
    return title[:80]


def _detect_fast_tech(headers_lower: dict, body: str) -> List[str]:
    hdr_blob = " ".join(f"{k}: {v}" for k, v in headers_lower.items()).lower()
    body_low = (body or "")[:16384].lower()
    found = []
    for tech, needles in TECH_SIGNATURES.items():
        if any(n in hdr_blob or n in body_low for n in needles):
            found.append(tech)
    return found


def score_web_host(
    host: str,
    status: int,
    title: str = "",
    tech: list = None,
    redirect_to: str = "",
) -> Tuple[int, List[str]]:
    """Compute a bug bounty priority score and descriptive tags for a live HTTP host."""
    score = 0
    tags = []
    low_host = (host or "").lower()
    low_title = (title or "").lower()

    for tok in _HIGH_VALUE_HOST_TOKENS:
        if tok in low_host or tok in low_title:
            score += 25
            if tok not in tags and len(tags) < 4:
                tags.append(tok)

    for tok in _LOW_VALUE_HOST_TOKENS:
        if low_host.startswith(tok + ".") or f".{tok}." in low_host:
            score -= 25
            break

    if status == 200:
        score += 15
    elif status in (401, 403):
        score += 20
        tags.append("auth-gated")
    elif status in (500, 502, 503):
        score += 12
        tags.append("server-error")
    elif status in (301, 302, 307, 308):
        score += 5
        if redirect_to and "www." in redirect_to.lower() and "www." not in low_host:
            score -= 10

    for t in (tech or []):
        if t in _HIGH_VALUE_TECH:
            score += 10
            break

    return score, tags


def _build_candidates(host_or_url: str, extra_ports: tuple = ()) -> Tuple[str, List[str]]:
    raw = str(host_or_url or "").strip()
    if not raw:
        return "", []
    if raw.startswith(("http://", "https://")):
        parsed = urlparse(raw)
        host = parsed.netloc or parsed.hostname or raw
        return host, [raw]
    host = raw
    candidates = [f"https://{host}", f"http://{host}"]
    for p in extra_ports:
        scheme = "https" if int(p) in (443, 8443) else "http"
        candidates.append(f"{scheme}://{host}:{int(p)}")
    return host, candidates


def _build_service_record(host: str, url: str, resp: dict) -> dict:
    status = resp.get("status", 0)
    hdrs = resp.get("headers_lower") or {}
    body = resp.get("body", "")
    title = extract_html_title(body)
    server = hdrs.get("server") or hdrs.get("x-powered-by") or "-"
    redirect_to = hdrs.get("location", "")
    tech = _detect_fast_tech(hdrs, body)
    score, tags = score_web_host(host, status, title=title, tech=tech, redirect_to=redirect_to)
    return {
        "host": host,
        "url": url,
        "status": status,
        "title": title or "-",
        "content_length": len(resp.get("bytes") or b""),
        "server": server,
        "tech": tech,
        "redirect_to": redirect_to,
        "priority_score": score,
        "tags": tags,
    }


def _probe_single_host(session: PersistentSession, host_or_url: str, extra_ports: tuple = ()) -> dict:
    """Probe a single subdomain (HTTPS first, HTTP fallback, plus optional extra ports)."""
    host, candidates = _build_candidates(host_or_url, extra_ports=extra_ports)
    if not host or not candidates:
        return None

    for url in candidates:
        try:
            resp = session.request("GET", url, follow_redirects=False, max_bytes=131072)
            status = resp.get("status", 0)
            if not status:
                continue
            return _build_service_record(host, url, resp)
        except ScanCancelled:
            raise
        except Exception:
            continue
    return None


def probe_live_web_hosts(
    hosts: list,
    extra_ports: tuple = (),
    threads: int = 15,
    timeout: float = DEFAULT_TIMEOUT,
    proxy: str = None,
    session: PersistentSession = None,
    max_hosts: int = 80,
    cancel_event=None,
    use_async: bool = False,
    telemetry=None,
    delay: float = 0.0,
    default_headers: dict = None,
) -> dict:
    """Concurrently probe active subdomains for live HTTP/HTTPS services and rank by priority."""
    unique_hosts = [h for h in dict.fromkeys(hosts or []) if h][:max_hosts]
    if not unique_hosts:
        return {"hosts_probed": 0, "live_count": 0, "live_services": [], "prioritized_urls": [], "mode": "none"}

    probe_timeout = min(float(timeout or DEFAULT_TIMEOUT), 4.5)
    can_async = bool(use_async) and not proxy and (session is None or not session.proxy_url)
    mode = "async-h1" if can_async else "threaded-h1"
    print_info(f"Probing {len(unique_hosts)} active host(s) for live HTTP/HTTPS services ({mode})...")
    live = []

    if can_async:
        from core.async_http import run_async_probe_groups

        groups = []
        for h in unique_hosts:
            host, candidates = _build_candidates(h, extra_ports=extra_ports)
            if host and candidates:
                groups.append((host, candidates))
        eff_tel = telemetry if telemetry is not None else (session.telemetry if session is not None else None)
        eff_hdrs = default_headers if default_headers is not None else (session.default_headers if session is not None else None)
        eff_delay = delay if delay else (session.delay if session is not None else 0.0)
        concurrency = max(16, min(int(threads or 15) * 3, 100, max(1, len(groups))))
        hits = run_async_probe_groups(
            groups,
            concurrency=concurrency,
            timeout=probe_timeout,
            delay=eff_delay,
            max_bytes=131072,
            default_headers=eff_hdrs,
            telemetry=eff_tel,
            cancel_event=cancel_event,
        )
        for host, url, resp in hits:
            live.append(_build_service_record(host, url, resp))
    else:
        with managed_session(
            session,
            timeout=probe_timeout,
            proxy_url=proxy,
            default_headers=default_headers,
            delay=delay,
            follow_redirects=False,
            max_retries=0,
            use_cookie_jar=False,
            telemetry=telemetry,
            cancel_event=cancel_event,
        ) as sess:
            worker_count = max(1, min(int(threads or 10), 20, len(unique_hosts)))
            with LiveProgress("Probing live hosts", len(unique_hosts), unit="host") as prog:
                with ScanThreadPool(max_workers=worker_count, cancel_event=cancel_event) as pool:
                    futures = {pool.submit(_probe_single_host, sess, h, extra_ports): h for h in unique_hosts}
                    for fut in as_completed(futures):
                        if cancel_event is not None and cancel_event.is_set():
                            break
                        try:
                            item = fut.result()
                        except ScanCancelled:
                            break
                        except Exception:
                            prog.update(1)
                            continue
                        if item:
                            live.append(item)
                        prog.update(1)

    live.sort(key=lambda x: (-x["priority_score"], x["host"]))

    if live:
        rows = [
            [
                str(s["status"]),
                s["url"],
                s["title"][:36],
                ", ".join(s["tech"][:2]) or s["server"][:18],
                str(s["priority_score"]),
            ]
            for s in live[:20]
        ]
        print_success(f"Live HTTP Prober discovered {len(live)}/{len(unique_hosts)} web service(s) (priority-ranked):")
        print_table(["Status", "URL", "Title", "Tech / Server", "Score"], rows)

    return {
        "hosts_probed": len(unique_hosts),
        "live_count": len(live),
        "live_services": live,
        "prioritized_urls": [s["url"] for s in live],
        "mode": mode,
    }
