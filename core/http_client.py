"""
High-Performance HTTP Client v2 (Pure Python Standard Library).

Features:
- Per-thread HTTP/HTTPS connection pooling & Keep-Alive
- Bounded response reading (max_bytes) to prevent OOM on huge responses
- Adaptive retry & HTTP 429/503 Retry-After throttling
- Thread-safe automatic Cookie Jar with explicit header precedence
- Cooperative cancellation via threading.Event (ScanCancelled)
- Request telemetry (requests, errors, retries, throttled, latency, bytes, status histogram)
- Upstream HTTP/HTTPS proxy tunneling (CONNECT) for Burp Suite / OWASP ZAP
"""

import ssl
import time
import zlib
import shlex
import threading
import http.client
from contextlib import contextmanager
from urllib.parse import urlparse, urljoin

from core.config import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT
from core.concurrency import ScanCancelled
from core.coverage import is_waf_block_response

DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap per response
_SENSITIVE_HEADER_KEYS = {"authorization", "cookie", "x-api-key", "proxy-authorization", "x-auth-token"}


def build_curl_reproducer(
    method: str,
    url: str,
    headers: dict = None,
    body=None,
    redact_auth: bool = True,
) -> str:
    """Build a safe, copy-pasteable `curl` command reproducing an HTTP audit check.

    Sensitive auth headers are redacted by default so reports never leak live credentials.
    """
    parts = ["curl", "-i", "-sS", "-k"]
    m = str(method or "GET").upper()
    if m != "GET":
        parts.extend(["-X", m])
    for k, v in (headers or {}).items():
        kl = str(k).lower()
        if kl in ("host", "connection", "content-length"):
            continue
        val = "<REDACTED>" if (redact_auth and kl in _SENSITIVE_HEADER_KEYS) else str(v)
        parts.extend(["-H", shlex.quote(f"{k}: {val}")])
    if body not in (None, "", b""):
        body_str = body.decode("utf-8", errors="replace") if isinstance(body, (bytes, bytearray)) else str(body)
        if len(body_str) > 512:
            body_str = body_str[:512] + "..."
        parts.extend(["--data-raw", shlex.quote(body_str)])
    parts.append(shlex.quote(str(url)))
    return " ".join(parts)


def normalize_url(target: str) -> str:
    """Ensure target URL includes an HTTP/HTTPS scheme."""
    target = target.strip()
    if not target.startswith("http://") and not target.startswith("https://"):
        return "https://" + target
    return target


def parse_cli_headers(header_list=None, cookie_str: str = None) -> dict:
    """Parse CLI -H 'Key: Value' flags and --cookie string into a header dict."""
    headers = {}
    for raw in (header_list or []):
        if ":" in raw:
            key, val = raw.split(":", 1)
            key = key.strip()
            if key:
                headers[key] = val.strip()
    if cookie_str:
        headers["Cookie"] = cookie_str.strip()
    return headers


def _decode_content(content: bytes, encoding: str) -> bytes:
    """Safely decompress gzip/deflate response payloads if present."""
    enc = (encoding or "").lower().strip()
    try:
        if enc == "gzip":
            return zlib.decompress(content, 16 + zlib.MAX_WBITS)
        if enc == "deflate":
            try:
                return zlib.decompress(content, zlib.MAX_WBITS)
            except zlib.error:
                return zlib.decompress(content, -zlib.MAX_WBITS)
    except Exception:
        pass
    return content


def _parse_cookie_pairs(header_val: str) -> dict:
    """Parse 'a=1; b=2' Cookie header into an ordered dict."""
    pairs = {}
    for chunk in (header_val or "").split(";"):
        if "=" in chunk:
            k, v = chunk.split("=", 1)
            k = k.strip()
            if k:
                pairs[k] = v.strip()
    return pairs


def _parse_retry_after(value: str, cap: float = 10.0) -> float:
    """Parse numeric Retry-After header seconds, capped safely."""
    if not value:
        return 0.0
    try:
        secs = float(value.strip())
        return max(0.0, min(secs, cap))
    except (ValueError, TypeError):
        return 0.0


class HttpTelemetry:
    """Thread-safe HTTP telemetry collector shareable across multiple sessions in one scan."""

    def __init__(self):
        self._lock = threading.Lock()
        self.started_at = time.monotonic()
        self.requests = 0
        self.errors = 0
        self.retries = 0
        self.throttled = 0
        self.waf_blocks = 0
        self.bytes_read = 0
        self.total_latency_s = 0.0
        self.status_counts = {}

    def record(self, status: int = None, latency_s: float = 0.0, nbytes: int = 0,
               error: bool = False, retry: bool = False, throttled: bool = False,
               waf_blocked: bool = False):
        with self._lock:
            if status is not None:
                self.requests += 1
                self.total_latency_s += max(0.0, latency_s)
                self.bytes_read += max(0, nbytes)
                code_key = str(status)
                self.status_counts[code_key] = self.status_counts.get(code_key, 0) + 1
            if error:
                self.errors += 1
            if retry:
                self.retries += 1
            if throttled:
                self.throttled += 1
            if waf_blocked:
                self.waf_blocks += 1

    def snapshot(self) -> dict:
        with self._lock:
            elapsed = max(0.001, time.monotonic() - self.started_at)
            avg_ms = (self.total_latency_s / self.requests * 1000.0) if self.requests else 0.0
            return {
                "requests": self.requests,
                "errors": self.errors,
                "retries": self.retries,
                "throttled": self.throttled,
                "waf_blocks": self.waf_blocks,
                "bytes_read": self.bytes_read,
                "avg_latency_ms": round(avg_ms, 1),
                "rps": round(self.requests / elapsed, 2),
                "status_counts": dict(self.status_counts),
            }


class PersistentSession:
    """
    Maintains persistent HTTP/HTTPS connections per thread.
    Supports connection pooling, HTTP Keep-Alive, thread-safe rate limiting,
    bounded response reads, adaptive 429/503 retries, Cookie Jar, telemetry,
    cooperative cancellation, custom headers/cookies, redirects, and proxy tunneling.
    """

    def __init__(
        self,
        timeout: float = DEFAULT_TIMEOUT,
        user_agent: str = None,
        proxy_url: str = None,
        default_headers: dict = None,
        delay: float = 0.0,
        follow_redirects: bool = False,
        max_redirects: int = 3,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_retries: int = 1,
        use_cookie_jar: bool = True,
        cancel_event: threading.Event = None,
        telemetry: HttpTelemetry = None,
        http2: bool = False,
        reauth_callback=None,
    ):
        self.timeout = timeout
        self.user_agent = user_agent or DEFAULT_USER_AGENT
        self.proxy_url = proxy_url
        self.default_headers = dict(default_headers) if default_headers else {}
        self.delay = max(0.0, float(delay or 0.0))
        self._adaptive_delay = 0.0
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.max_bytes = max(1024, int(max_bytes or DEFAULT_MAX_BYTES))
        self.max_retries = max(0, int(max_retries))
        self.use_cookie_jar = bool(use_cookie_jar)
        self.cancel_event = cancel_event
        self.telemetry = telemetry if telemetry is not None else HttpTelemetry()
        self.http2_requested = bool(http2)
        self.reauth_callback = reauth_callback
        self._reauth_lock = threading.Lock()
        self._reauth_in_progress = threading.local()
        self._httpx_client = None
        if self.http2_requested:
            try:
                import httpx  # optional extra [http2]
                kw = {"http2": True, "verify": False, "timeout": self.timeout, "follow_redirects": False}
                if proxy_url:
                    kw["proxy"] = proxy_url if "://" in proxy_url else f"http://{proxy_url}"
                self._httpx_client = httpx.Client(**kw)
            except Exception:
                self._httpx_client = None

        self._local = threading.local()
        self._rate_lock = threading.Lock()
        self._conn_lock = threading.Lock()
        self._cookie_lock = threading.Lock()
        self._cookies = {}  # host_lower -> {name: value}
        self._tracked_conns = []
        self._next_allowed_time = 0.0

        self.ssl_ctx = ssl.create_default_context()
        self.ssl_ctx.check_hostname = False
        self.ssl_ctx.verify_mode = ssl.CERT_NONE

        self.proxy_host = None
        self.proxy_port = None
        if proxy_url:
            p_url = proxy_url if "://" in proxy_url else f"http://{proxy_url}"
            parsed_proxy = urlparse(p_url)
            self.proxy_host = parsed_proxy.hostname
            self.proxy_port = parsed_proxy.port or 8080

    def _sleep_cancelable(self, seconds: float):
        if seconds <= 0:
            return
        if self.cancel_event is not None:
            if self.cancel_event.wait(seconds):
                raise ScanCancelled("Scan dibatalkan oleh pengguna.")
        else:
            time.sleep(seconds)

    def _check_cancelled(self):
        if self.cancel_event is not None and self.cancel_event.is_set():
            raise ScanCancelled("Scan dibatalkan oleh pengguna.")

    def _wait_rate_limit(self):
        """Enforce global inter-request delay (configured + adaptive) safely across threads."""
        self._check_cancelled()
        effective_delay = max(self.delay, self._adaptive_delay)
        if effective_delay <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            wait_for = self._next_allowed_time - now
            if wait_for > 0:
                self._next_allowed_time += effective_delay
            else:
                self._next_allowed_time = now + effective_delay
                wait_for = 0.0
        if wait_for > 0:
            self._sleep_cancelable(wait_for)

    def _store_cookies(self, host: str, set_cookies: list):
        if not self.use_cookie_jar or not host or not set_cookies:
            return
        hkey = host.lower()
        with self._cookie_lock:
            bucket = self._cookies.setdefault(hkey, {})
            for raw in set_cookies:
                first = raw.split(";", 1)[0].strip()
                if "=" in first:
                    name, val = first.split("=", 1)
                    name = name.strip()
                    if name:
                        bucket[name] = val.strip()

    def _merged_cookie_header(self, host: str, explicit_cookie: str = None) -> str:
        merged = {}
        if self.use_cookie_jar and host:
            with self._cookie_lock:
                merged.update(self._cookies.get(host.lower(), {}))
        if explicit_cookie:
            merged.update(_parse_cookie_pairs(explicit_cookie))
        if not merged:
            return ""
        return "; ".join(f"{k}={v}" for k, v in merged.items())

    def get_cookies(self, host: str = None) -> dict:
        with self._cookie_lock:
            if host:
                return dict(self._cookies.get(host.lower(), {}))
            return {h: dict(v) for h, v in self._cookies.items()}

    def stats(self) -> dict:
        """Return HTTP request telemetry summary."""
        return self.telemetry.snapshot()

    def _get_connection(self, host: str, port: int, is_ssl: bool):
        if not hasattr(self._local, "connections"):
            self._local.connections = {}

        key = (host, port, is_ssl, self.proxy_host, self.proxy_port)
        conn = self._local.connections.get(key)

        if conn is None:
            if self.proxy_host and self.proxy_port:
                if is_ssl:
                    conn = http.client.HTTPSConnection(
                        self.proxy_host,
                        port=self.proxy_port,
                        timeout=self.timeout,
                        context=self.ssl_ctx,
                    )
                    conn.set_tunnel(host, port)
                else:
                    conn = http.client.HTTPConnection(
                        self.proxy_host, port=self.proxy_port, timeout=self.timeout
                    )
            else:
                if is_ssl:
                    conn = http.client.HTTPSConnection(
                        host, port=port, timeout=self.timeout, context=self.ssl_ctx
                    )
                else:
                    conn = http.client.HTTPConnection(host, port=port, timeout=self.timeout)
            self._local.connections[key] = conn
            with self._conn_lock:
                self._tracked_conns.append(conn)

        return conn

    def close(self):
        """Close all pooled HTTP connections opened by this session."""
        if self._httpx_client is not None:
            try:
                self._httpx_client.close()
            except Exception:
                pass
            self._httpx_client = None
        with self._conn_lock:
            conns = self._tracked_conns
            self._tracked_conns = []
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass
        if hasattr(self._local, "connections"):
            self._local.connections.clear()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()

    def _drop_connection(self, host: str, port: int, is_ssl: bool, conn):
        try:
            conn.close()
        except Exception:
            pass
        key = (host, port, is_ssl, self.proxy_host, self.proxy_port)
        if hasattr(self._local, "connections") and key in self._local.connections:
            del self._local.connections[key]

    def _read_bounded(self, resp, limit: int) -> tuple:
        """Read at most `limit` bytes from HTTPResponse; return (bytes, truncated)."""
        data = resp.read(limit + 1)
        if len(data) > limit:
            return data[:limit], True
        return data, False

    def _send_once(self, method: str, url: str, headers=None, body=None, max_bytes: int = None) -> dict:
        self._check_cancelled()
        parsed = urlparse(url)
        is_ssl = parsed.scheme == "https"
        host = parsed.hostname
        port = parsed.port or (443 if is_ssl else 80)
        read_limit = max(1024, int(max_bytes or self.max_bytes))

        if self.proxy_host and not is_ssl:
            path = url
        else:
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query

        req_headers = {
            "Host": parsed.netloc or host,
            "User-Agent": self.user_agent,
            "Accept": "*/*",
            "Connection": "keep-alive",
        }
        if self.default_headers:
            req_headers.update(self.default_headers)
        if headers:
            req_headers.update(headers)

        # Merge automatic cookie jar with explicit Cookie header (case-insensitive lookup)
        cookie_key = next((k for k in req_headers if k.lower() == "cookie"), None)
        explicit_cookie = req_headers.get(cookie_key) if cookie_key else None
        merged_cookie = self._merged_cookie_header(host, explicit_cookie)
        if merged_cookie:
            req_headers[cookie_key or "Cookie"] = merged_cookie

        if self._httpx_client is not None:
            return self._send_once_httpx(method, url, req_headers, body, read_limit, host)

        attempts = self.max_retries + 1
        last_exc = None

        for attempt in range(attempts):
            self._wait_rate_limit()
            conn = self._get_connection(host, port, is_ssl)
            t0 = time.monotonic()
            truncated = False

            try:
                conn.request(method, path, body=body, headers=req_headers)
                resp = conn.getresponse()
                raw_bytes, truncated = self._read_bounded(resp, read_limit)
                elapsed = time.monotonic() - t0
            except ScanCancelled:
                raise
            except Exception as exc:
                last_exc = exc
                self._drop_connection(host, port, is_ssl, conn)
                if attempt + 1 < attempts:
                    self.telemetry.record(retry=True)
                    # Immediate reconnect on first broken keep-alive, brief backoff after
                    if attempt > 0:
                        self._sleep_cancelable(min(0.4 * (2 ** (attempt - 1)), 2.0))
                    continue
                self.telemetry.record(error=True)
                raise

            if truncated:
                # Discard connection so unread trailing body does not poison keep-alive stream
                self._drop_connection(host, port, is_ssl, conn)

            resp_headers = dict(resp.getheaders())
            headers_lower = {k.lower(): v for k, v in resp_headers.items()}
            set_cookies = resp.headers.get_all("Set-Cookie") or []
            self._store_cookies(host, set_cookies)

            content = _decode_content(raw_bytes, headers_lower.get("content-encoding", ""))
            body_text = content.decode("utf-8", errors="ignore")
            waf_hit = is_waf_block_response(resp.status, headers_lower, body_text)
            self.telemetry.record(
                status=resp.status,
                latency_s=elapsed,
                nbytes=len(raw_bytes),
                waf_blocked=waf_hit,
            )

            # Handle rate-limiting (429) or transient 503 with bounded retry & adaptive backoff
            if resp.status in (429, 503) and attempt + 1 < attempts:
                self.telemetry.record(retry=True, throttled=(resp.status == 429))
                if resp.status == 429:
                    with self._rate_lock:
                        self._adaptive_delay = min(max(self._adaptive_delay + 0.25, 0.25), 3.0)
                retry_after = _parse_retry_after(headers_lower.get("retry-after", ""), cap=5.0)
                wait_s = retry_after if retry_after > 0 else min(0.5 * (2 ** attempt), 3.0)
                self._sleep_cancelable(wait_s)
                continue

            return {
                "status": resp.status,
                "headers": resp_headers,
                "headers_lower": headers_lower,
                "set_cookies": set_cookies,
                "body": body_text,
                "bytes": content,
                "truncated": truncated,
                "elapsed": elapsed,
                "protocol": "HTTP/1.1",
                "url": url,
            }

        self.telemetry.record(error=True)
        raise last_exc

    def _send_once_httpx(self, method: str, url: str, req_headers: dict, body, read_limit: int, host: str) -> dict:
        """Optional HTTP/2 transport path when `web-sentinel[http2]` is installed."""
        attempts = self.max_retries + 1
        last_exc = None
        clean_hdrs = {k: v for k, v in req_headers.items() if k.lower() not in ("host", "connection")}

        for attempt in range(attempts):
            self._wait_rate_limit()
            t0 = time.monotonic()
            try:
                with self._httpx_client.stream(method, url, headers=clean_hdrs, content=body) as resp:
                    chunks = []
                    total = 0
                    truncated = False
                    for chunk in resp.iter_bytes():
                        if total + len(chunk) > read_limit:
                            chunks.append(chunk[: read_limit - total])
                            truncated = True
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    raw_bytes = b"".join(chunks)
                    elapsed = time.monotonic() - t0
                    resp_headers = dict(resp.headers.items())
                    headers_lower = {k.lower(): v for k, v in resp_headers.items()}
                    set_cookies = resp.headers.get_list("set-cookie")
                    status = resp.status_code
                    proto = getattr(resp, "http_version", "HTTP/2")
            except ScanCancelled:
                raise
            except Exception as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    self.telemetry.record(retry=True)
                    self._sleep_cancelable(min(0.4 * (2 ** attempt), 2.0))
                    continue
                self.telemetry.record(error=True)
                raise

            self._store_cookies(host, set_cookies)
            body_text = raw_bytes.decode("utf-8", errors="ignore")
            waf_hit = is_waf_block_response(status, headers_lower, body_text)
            self.telemetry.record(
                status=status,
                latency_s=elapsed,
                nbytes=len(raw_bytes),
                waf_blocked=waf_hit,
            )

            if status in (429, 503) and attempt + 1 < attempts:
                self.telemetry.record(retry=True, throttled=(status == 429))
                retry_after = _parse_retry_after(headers_lower.get("retry-after", ""), cap=5.0)
                self._sleep_cancelable(retry_after if retry_after > 0 else min(0.5 * (2 ** attempt), 3.0))
                continue

            return {
                "status": status,
                "headers": resp_headers,
                "headers_lower": headers_lower,
                "set_cookies": set_cookies,
                "body": body_text,
                "bytes": raw_bytes,
                "truncated": truncated,
                "elapsed": elapsed,
                "protocol": proto,
                "url": url,
            }
        self.telemetry.record(error=True)
        raise last_exc

    def request(
        self,
        method: str,
        url: str,
        headers=None,
        body=None,
        follow_redirects: bool = None,
        max_bytes: int = None,
        allow_reauth: bool = True,
    ) -> dict:
        """Execute an HTTP request, optionally following redirects and refreshing expired sessions on 401."""
        should_follow = self.follow_redirects if follow_redirects is None else follow_redirects
        current_url = url
        current_method = method.upper()
        current_body = body
        redirects = 0
        reauthed = False

        while True:
            resp = self._send_once(
                current_method, current_url, headers=headers, body=current_body, max_bytes=max_bytes
            )
            if (
                resp["status"] == 401
                and allow_reauth
                and not reauthed
                and self.reauth_callback is not None
                and not getattr(self._reauth_in_progress, "active", False)
            ):
                with self._reauth_lock:
                    self._reauth_in_progress.active = True
                    try:
                        refreshed = bool(self.reauth_callback(self))
                    except ScanCancelled:
                        raise
                    except Exception:
                        refreshed = False
                    finally:
                        self._reauth_in_progress.active = False
                if refreshed:
                    reauthed = True
                    current_url = url
                    current_method = method.upper()
                    current_body = body
                    redirects = 0
                    continue

            if not should_follow or resp["status"] not in (301, 302, 303, 307, 308):
                return resp

            location = resp["headers_lower"].get("location")
            if not location or redirects >= self.max_redirects:
                return resp

            current_url = urljoin(current_url, location.strip())
            if resp["status"] in (301, 302, 303) and current_method == "POST":
                current_method = "GET"
                current_body = None
            redirects += 1


@contextmanager
def managed_session(session: PersistentSession = None, **kwargs):
    """Yield caller's session or open and auto-close a temporary PersistentSession."""
    if session is not None:
        yield session
        return
    created = PersistentSession(**kwargs)
    try:
        yield created
    finally:
        created.close()
