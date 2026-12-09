"""
Pure-Stdlib Async HTTP Batch Worker for Web-Sentinel (Zero External Dependencies).

Designed for large-scope probing (Live Web Prober, bulk template batches, URL checks)
using Python's built-in `asyncio.open_connection` without adding external libraries.

Features:
- Bounded concurrency via `asyncio.Semaphore` (scales cleanly on Termux & CI containers)
- Global inter-request rate limiting (`delay`) and per-request timeouts
- Bounded response reads (`max_bytes`), chunked transfer decoding, gzip/deflate decoding
- Deterministic transport cleanup (`writer.close()` + `wait_closed()`) — 0 ResourceWarnings
- Cooperative cancellation via `threading.Event` (`cancel_event`)
- Shared `HttpTelemetry` recording identical to `PersistentSession`
"""

import asyncio
import ssl
import time
from urllib.parse import urljoin, urlparse

from core.config import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT
from core.coverage import is_waf_block_response
from core.http_client import DEFAULT_MAX_BYTES, HttpTelemetry, _decode_content

MAX_HEADER_BYTES = 65536


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _parse_headers(raw_head: bytes) -> tuple:
    """Parse HTTP status line and header block into (status, headers, headers_lower, set_cookies)."""
    text = raw_head.decode("iso-8859-1", errors="replace")
    lines = text.splitlines()
    if not lines:
        raise ValueError("Empty HTTP status line")

    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
        raise ValueError(f"Malformed HTTP status line: {lines[0][:60]}")
    status = int(parts[1])

    headers = {}
    headers_lower = {}
    set_cookies = []
    for line in lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip()
        val = v.strip()
        if not key:
            continue
        kl = key.lower()
        if kl == "set-cookie":
            set_cookies.append(val)
        if kl in headers_lower:
            headers_lower[kl] = f"{headers_lower[kl]}, {val}"
            headers[key] = headers_lower[kl]
        else:
            headers[key] = val
            headers_lower[kl] = val
    return status, headers, headers_lower, set_cookies


async def _read_chunked(reader: asyncio.StreamReader, limit: int) -> tuple:
    """Read HTTP/1.1 chunked body up to `limit` bytes; return (raw_bytes, truncated)."""
    chunks = []
    total = 0
    truncated = False

    while True:
        size_line = await reader.readline()
        if not size_line:
            break
        size_token = size_line.split(b";", 1)[0].strip()
        if not size_token:
            continue
        try:
            chunk_size = int(size_token, 16)
        except ValueError:
            break
        if chunk_size == 0:
            break

        remaining = chunk_size
        while remaining > 0:
            data = await reader.read(min(remaining, 16384))
            if not data:
                return b"".join(chunks), truncated
            remaining -= len(data)
            if total < limit:
                take = min(len(data), limit - total)
                chunks.append(data[:take])
                total += take
                if take < len(data):
                    truncated = True
                    return b"".join(chunks), True
            else:
                return b"".join(chunks), True

        # Consume trailing CRLF after chunk payload
        await reader.readexactly(2)

    return b"".join(chunks), truncated


async def _read_body_bounded(
    reader: asyncio.StreamReader,
    method: str,
    status: int,
    headers_lower: dict,
    limit: int,
) -> tuple:
    """Read HTTP response body up to `limit` bytes; return (raw_bytes, truncated)."""
    if method == "HEAD" or (100 <= status < 200) or status in (204, 304):
        return b"", False

    te = headers_lower.get("transfer-encoding", "").lower()
    if "chunked" in te:
        return await _read_chunked(reader, limit)

    cl_raw = headers_lower.get("content-length")
    if cl_raw is not None:
        try:
            content_len = max(0, int(cl_raw.strip()))
        except ValueError:
            content_len = None
        if content_len is not None:
            to_read = min(content_len, limit)
            chunks = []
            got = 0
            while got < to_read:
                data = await reader.read(min(to_read - got, 16384))
                if not data:
                    break
                chunks.append(data)
                got += len(data)
            return b"".join(chunks), (content_len > limit)

    chunks = []
    total = 0
    while True:
        data = await reader.read(min(16384, (limit + 1) - total))
        if not data:
            break
        chunks.append(data)
        total += len(data)
        if total > limit:
            merged = b"".join(chunks)
            return merged[:limit], True
    return b"".join(chunks), False


async def _read_headers_block(reader: asyncio.StreamReader) -> tuple:
    """Read until CRLFCRLF (or LFLF) header separator; return (header_bytes, overflow_bytes)."""
    buf = bytearray()
    while len(buf) < MAX_HEADER_BYTES:
        chunk = await reader.read(4096)
        if not chunk:
            break
        buf.extend(chunk)
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            return bytes(buf[:idx]), bytes(buf[idx + 4:])
        idx2 = buf.find(b"\n\n")
        if idx2 != -1:
            return bytes(buf[:idx2]), bytes(buf[idx2 + 2:])
    raise ValueError("HTTP headers incomplete or exceeded safety limit")


class _PrefixedReader:
    """Minimal StreamReader adapter that serves leftover bytes read alongside headers."""

    def __init__(self, prefix: bytes, inner: asyncio.StreamReader):
        self._buf = bytearray(prefix)
        self._inner = inner

    async def read(self, n: int = -1) -> bytes:
        if self._buf:
            if n < 0 or n >= len(self._buf):
                out = bytes(self._buf)
                self._buf.clear()
                return out
            out = bytes(self._buf[:n])
            del self._buf[:n]
            return out
        return await self._inner.read(n)

    async def readline(self) -> bytes:
        if self._buf:
            nl = self._buf.find(b"\n")
            if nl != -1:
                out = bytes(self._buf[: nl + 1])
                del self._buf[: nl + 1]
                return out
            prefix = bytes(self._buf)
            self._buf.clear()
            return prefix + await self._inner.readline()
        return await self._inner.readline()

    async def readexactly(self, n: int) -> bytes:
        chunks = []
        need = n
        while need > 0:
            data = await self.read(need)
            if not data:
                break
            chunks.append(data)
            need -= len(data)
        return b"".join(chunks)


class _AsyncRateLimiter:
    def __init__(self, delay: float):
        self.delay = max(0.0, float(delay or 0.0))
        self._lock = asyncio.Lock()
        self._next_time = 0.0

    async def wait(self):
        if self.delay <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait_for = self._next_time - now
            if wait_for > 0:
                self._next_time += self.delay
            else:
                self._next_time = now + self.delay
                wait_for = 0.0
        if wait_for > 0:
            await asyncio.sleep(wait_for)


async def _send_once_async(
    method: str,
    url: str,
    headers: dict = None,
    body=None,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    default_headers: dict = None,
    user_agent: str = None,
    ssl_ctx: ssl.SSLContext = None,
    telemetry: HttpTelemetry = None,
    rate_limiter: _AsyncRateLimiter = None,
) -> dict:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Unsupported URL for async HTTP: {url}")

    is_ssl = parsed.scheme == "https"
    host = parsed.hostname
    port = parsed.port or (443 if is_ssl else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    read_limit = max(1024, int(max_bytes or DEFAULT_MAX_BYTES))

    req_headers = {
        "Host": parsed.netloc or host,
        "User-Agent": user_agent or DEFAULT_USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }
    if default_headers:
        req_headers.update(default_headers)
    if headers:
        req_headers.update(headers)
    # Enforce Connection: close so sockets terminate cleanly without keep-alive leaks
    for k in list(req_headers.keys()):
        if k.lower() == "connection":
            req_headers[k] = "close"

    body_bytes = b""
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            body_bytes = bytes(body)
        else:
            body_bytes = str(body).encode("utf-8")
        if not any(k.lower() == "content-length" for k in req_headers):
            req_headers["Content-Length"] = str(len(body_bytes))

    head_lines = [f"{method.upper()} {path} HTTP/1.1"]
    for k, v in req_headers.items():
        head_lines.append(f"{k}: {v}")
    raw_req = ("\r\n".join(head_lines) + "\r\n\r\n").encode("iso-8859-1", errors="replace") + body_bytes

    if rate_limiter is not None:
        await rate_limiter.wait()

    writer = None
    t0 = time.monotonic()
    try:
        conn_coro = asyncio.open_connection(
            host,
            port,
            ssl=(ssl_ctx or _build_ssl_context()) if is_ssl else None,
            server_hostname=host if is_ssl else None,
        )
        reader, writer = await asyncio.wait_for(conn_coro, timeout=timeout)
        writer.write(raw_req)
        await asyncio.wait_for(writer.drain(), timeout=timeout)

        raw_head, leftover = await asyncio.wait_for(_read_headers_block(reader), timeout=timeout)
        status, resp_headers, headers_lower, set_cookies = _parse_headers(raw_head)
        prefixed = _PrefixedReader(leftover, reader)
        raw_bytes, truncated = await asyncio.wait_for(
            _read_body_bounded(prefixed, method.upper(), status, headers_lower, read_limit),
            timeout=timeout,
        )
        elapsed = time.monotonic() - t0
    except Exception:
        if telemetry is not None:
            telemetry.record(error=True)
        raise
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except Exception:
                pass

    content = _decode_content(raw_bytes, headers_lower.get("content-encoding", ""))
    body_text = content.decode("utf-8", errors="ignore")
    if telemetry is not None:
        waf_hit = is_waf_block_response(status, headers_lower, body_text)
        telemetry.record(
            status=status,
            latency_s=elapsed,
            nbytes=len(raw_bytes),
            throttled=(status == 429),
            waf_blocked=waf_hit,
        )

    return {
        "status": status,
        "headers": resp_headers,
        "headers_lower": headers_lower,
        "set_cookies": set_cookies,
        "body": body_text,
        "bytes": content,
        "truncated": truncated,
        "elapsed": elapsed,
        "protocol": "HTTP/1.1-async",
        "url": url,
    }


async def async_request(
    method: str,
    url: str,
    headers: dict = None,
    body=None,
    follow_redirects: bool = False,
    max_redirects: int = 3,
    timeout: float = DEFAULT_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_BYTES,
    default_headers: dict = None,
    user_agent: str = None,
    ssl_ctx: ssl.SSLContext = None,
    telemetry: HttpTelemetry = None,
    rate_limiter: _AsyncRateLimiter = None,
) -> dict:
    """Execute one async HTTP/1.1 request with optional bounded redirect following."""
    current_url = url
    current_method = str(method or "GET").upper()
    current_body = body
    redirects = 0

    while True:
        resp = await _send_once_async(
            current_method,
            current_url,
            headers=headers,
            body=current_body,
            timeout=timeout,
            max_bytes=max_bytes,
            default_headers=default_headers,
            user_agent=user_agent,
            ssl_ctx=ssl_ctx,
            telemetry=telemetry,
            rate_limiter=rate_limiter,
        )
        if not follow_redirects or resp["status"] not in (301, 302, 303, 307, 308):
            return resp
        location = resp["headers_lower"].get("location")
        if not location or redirects >= max_redirects:
            return resp
        current_url = urljoin(current_url, location.strip())
        if resp["status"] in (301, 302, 303) and current_method == "POST":
            current_method = "GET"
            current_body = None
        redirects += 1


async def async_batch(
    specs: list,
    concurrency: int = 40,
    timeout: float = DEFAULT_TIMEOUT,
    delay: float = 0.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
    default_headers: dict = None,
    user_agent: str = None,
    telemetry: HttpTelemetry = None,
    cancel_event=None,
) -> list:
    """Execute a batch of HTTP specs concurrently; returns a list aligned with `specs` (None on error/cancel)."""
    if not specs:
        return []
    sem = asyncio.Semaphore(max(1, min(int(concurrency or 40), 200)))
    ssl_ctx = _build_ssl_context()
    limiter = _AsyncRateLimiter(delay) if delay and delay > 0 else None

    async def _run_one(spec):
        if cancel_event is not None and cancel_event.is_set():
            return None
        if isinstance(spec, str):
            spec_dict = {"method": "GET", "url": spec}
        else:
            spec_dict = spec
        async with sem:
            if cancel_event is not None and cancel_event.is_set():
                return None
            try:
                return await async_request(
                    method=spec_dict.get("method", "GET"),
                    url=spec_dict["url"],
                    headers=spec_dict.get("headers"),
                    body=spec_dict.get("body"),
                    follow_redirects=bool(spec_dict.get("follow_redirects", False)),
                    max_redirects=int(spec_dict.get("max_redirects", 3)),
                    timeout=float(spec_dict.get("timeout") or timeout),
                    max_bytes=int(spec_dict.get("max_bytes") or max_bytes),
                    default_headers=default_headers,
                    user_agent=user_agent,
                    ssl_ctx=ssl_ctx,
                    telemetry=telemetry,
                    rate_limiter=limiter,
                )
            except Exception:
                return None

    return list(await asyncio.gather(*(_run_one(s) for s in specs)))


async def async_probe_candidate_groups(
    candidate_groups: list,
    concurrency: int = 48,
    timeout: float = 4.5,
    delay: float = 0.0,
    max_bytes: int = 131072,
    default_headers: dict = None,
    user_agent: str = None,
    telemetry: HttpTelemetry = None,
    cancel_event=None,
) -> list:
    """Concurrently probe [(host, [candidate_urls]), ...], returning first live (host, url, resp) per group."""
    if not candidate_groups:
        return []
    sem = asyncio.Semaphore(max(1, min(int(concurrency or 48), 200)))
    ssl_ctx = _build_ssl_context()
    limiter = _AsyncRateLimiter(delay) if delay and delay > 0 else None

    async def _probe_group(host: str, urls: list):
        if cancel_event is not None and cancel_event.is_set():
            return None
        async with sem:
            for url in urls:
                if cancel_event is not None and cancel_event.is_set():
                    return None
                try:
                    resp = await async_request(
                        "GET",
                        url,
                        follow_redirects=False,
                        timeout=timeout,
                        max_bytes=max_bytes,
                        default_headers=default_headers,
                        user_agent=user_agent,
                        ssl_ctx=ssl_ctx,
                        telemetry=telemetry,
                        rate_limiter=limiter,
                    )
                    if resp and resp.get("status"):
                        return (host, url, resp)
                except Exception:
                    continue
        return None

    results = await asyncio.gather(*(_probe_group(h, urls) for h, urls in candidate_groups))
    return [r for r in results if r is not None]


def _run_coro_isolated(coro):
    """Run an asyncio coroutine in an isolated event loop with guaranteed loop & task cleanup."""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        try:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.run_until_complete(loop.shutdown_asyncgens())
        except Exception:
            pass
        finally:
            loop.close()


def run_async_batch(
    specs: list,
    concurrency: int = 40,
    timeout: float = DEFAULT_TIMEOUT,
    delay: float = 0.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
    default_headers: dict = None,
    user_agent: str = None,
    telemetry: HttpTelemetry = None,
    cancel_event=None,
) -> list:
    """Synchronous bridge to execute `async_batch` safely from any thread."""
    return _run_coro_isolated(
        async_batch(
            specs,
            concurrency=concurrency,
            timeout=timeout,
            delay=delay,
            max_bytes=max_bytes,
            default_headers=default_headers,
            user_agent=user_agent,
            telemetry=telemetry,
            cancel_event=cancel_event,
        )
    )


def run_async_probe_groups(
    candidate_groups: list,
    concurrency: int = 48,
    timeout: float = 4.5,
    delay: float = 0.0,
    max_bytes: int = 131072,
    default_headers: dict = None,
    user_agent: str = None,
    telemetry: HttpTelemetry = None,
    cancel_event=None,
) -> list:
    """Synchronous bridge to execute `async_probe_candidate_groups` safely from any thread."""
    return _run_coro_isolated(
        async_probe_candidate_groups(
            candidate_groups,
            concurrency=concurrency,
            timeout=timeout,
            delay=delay,
            max_bytes=max_bytes,
            default_headers=default_headers,
            user_agent=user_agent,
            telemetry=telemetry,
            cancel_event=cancel_event,
        )
    )
