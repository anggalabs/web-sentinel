"""
Lightweight High-Performance HTTP Client with Connection Pooling, Keep-Alive,
Controlled Redirects, Rate-Limit Delay, Custom Headers/Cookies, and Upstream Proxy Support.
Pure Python standard library (http.client, ssl, zlib) with zero dependencies.
Supports Burp Suite, OWASP ZAP, and Corporate Proxies.
"""

import ssl
import time
import zlib
import threading
import http.client
from contextlib import contextmanager
from urllib.parse import urlparse, urljoin

from core.config import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT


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
            return zlib.decompress(content, -zlib.MAX_WBITS)
    except Exception:
        pass
    return content


class PersistentSession:
    """
    Maintains persistent HTTP/HTTPS connections per thread.
    Supports connection pooling, HTTP Keep-Alive, thread-safe rate limiting,
    custom auth headers/cookies, optional redirect following, and HTTP proxy tunneling (CONNECT).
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
    ):
        self.timeout = timeout
        self.user_agent = user_agent or DEFAULT_USER_AGENT
        self.proxy_url = proxy_url
        self.default_headers = dict(default_headers) if default_headers else {}
        self.delay = max(0.0, float(delay or 0.0))
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects

        self._local = threading.local()
        self._rate_lock = threading.Lock()
        self._conn_lock = threading.Lock()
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

    def _wait_rate_limit(self):
        """Enforce global inter-request delay safely across worker threads."""
        if self.delay <= 0:
            return
        with self._rate_lock:
            now = time.monotonic()
            wait_for = self._next_allowed_time - now
            if wait_for > 0:
                self._next_allowed_time += self.delay
            else:
                self._next_allowed_time = now + self.delay
                wait_for = 0.0
        if wait_for > 0:
            time.sleep(wait_for)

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

    def _send_once(self, method: str, url: str, headers=None, body=None) -> dict:
        parsed = urlparse(url)
        is_ssl = parsed.scheme == "https"
        host = parsed.hostname
        port = parsed.port or (443 if is_ssl else 80)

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

        self._wait_rate_limit()
        conn = self._get_connection(host, port, is_ssl)

        try:
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw_bytes = resp.read()
        except Exception:
            # Reconnect once on broken keep-alive socket
            self._drop_connection(host, port, is_ssl, conn)
            new_conn = self._get_connection(host, port, is_ssl)
            new_conn.request(method, path, body=body, headers=req_headers)
            resp = new_conn.getresponse()
            raw_bytes = resp.read()

        resp_headers = dict(resp.getheaders())
        headers_lower = {k.lower(): v for k, v in resp_headers.items()}
        set_cookies = resp.headers.get_all("Set-Cookie") or []
        content = _decode_content(raw_bytes, headers_lower.get("content-encoding", ""))

        return {
            "status": resp.status,
            "headers": resp_headers,
            "headers_lower": headers_lower,
            "set_cookies": set_cookies,
            "body": content.decode("utf-8", errors="ignore"),
            "bytes": content,
            "url": url,
        }

    def request(
        self,
        method: str,
        url: str,
        headers=None,
        body=None,
        follow_redirects: bool = None,
    ) -> dict:
        """Execute an HTTP request, optionally following redirects up to max_redirects."""
        should_follow = self.follow_redirects if follow_redirects is None else follow_redirects
        current_url = url
        current_method = method.upper()
        current_body = body
        redirects = 0

        while True:
            resp = self._send_once(current_method, current_url, headers=headers, body=current_body)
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
