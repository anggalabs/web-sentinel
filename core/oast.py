"""Out-of-Band Application Security Testing (OAST) client & pure-stdlib listener.

Supports two zero-dependency callback modes:
1. Built-in local HTTP callback listener (`listen_addr="127.0.0.1:0"` or `"0.0.0.0:8899"`)
   with optional `public_url` override for NAT/tunnel/VPS deployments and offline tests.
2. External callback server (`oast_url`, supporting `{{token}}` subdomain or path token)
   with optional JSON/text polling endpoint (`poll_url`).
"""

import json
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from core.http_client import PersistentSession

TOKEN_RE = re.compile(r"\b(ws[0-9a-f]{10})\b", re.I)


class _OastCallbackHandler(BaseHTTPRequestHandler):
    """Lightweight HTTP handler recording inbound OAST callback probes."""

    protocol_version = "HTTP/1.1"
    oast_owner = None

    def log_message(self, fmt, *args):
        return

    def _handle_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = ""
        if length > 0:
            body = self.rfile.read(min(length, 8192)).decode("utf-8", errors="replace")

        hdr_blob = "\n".join(f"{k}: {v}" for k, v in self.headers.items())
        haystack = f"{self.path}\n{hdr_blob}\n{body}"
        match = TOKEN_RE.search(haystack)
        if match and self.oast_owner is not None:
            token = match.group(1).lower()
            remote = self.client_address[0] if self.client_address else "-"
            self.oast_owner._record_local_hit(
                token=token,
                method=self.command,
                path=self.path,
                remote_addr=remote,
                user_agent=self.headers.get("User-Agent", ""),
            )

        payload = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):
        self._handle_any()

    def do_POST(self):
        self._handle_any()

    def do_PUT(self):
        self._handle_any()

    def do_HEAD(self):
        self._handle_any()

    def do_OPTIONS(self):
        self._handle_any()


class OastClient:
    """Thread-safe OAST probe registry, callback URL builder, and hit correlator."""

    def __init__(
        self,
        oast_url: str = None,
        poll_url: str = None,
        listen_addr: str = None,
        public_url: str = None,
        proxy_url: str = None,
        timeout: float = 5.0,
    ):
        self.oast_url = (oast_url or "").strip()
        self.poll_url = (poll_url or "").strip()
        self.public_url = (public_url or "").strip().rstrip("/")
        self.proxy_url = proxy_url
        self.timeout = timeout

        self._lock = threading.Lock()
        self._probes: Dict[str, dict] = {}
        self._hits: List[dict] = []
        self._seen_hit_keys = set()

        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.listen_url = ""

        if listen_addr:
            self._start_listener(listen_addr)

    @property
    def enabled(self) -> bool:
        return bool(self.oast_url or self.listen_url)

    def _start_listener(self, listen_addr: str):
        raw = str(listen_addr).strip()
        if raw.startswith(("http://", "https://")):
            parsed = urlparse(raw)
            host = parsed.hostname or "127.0.0.1"
            port = parsed.port or 0
        elif ":" in raw:
            host, port_str = raw.rsplit(":", 1)
            host = host.strip() or "127.0.0.1"
            port = int(port_str.strip() or 0)
        else:
            host = raw or "127.0.0.1"
            port = 0

        owner = self

        class _BoundHandler(_OastCallbackHandler):
            oast_owner = owner

        self._server = ThreadingHTTPServer((host, port), _BoundHandler)
        bound_host, bound_port = self._server.server_address[:2]
        adv_host = "127.0.0.1" if bound_host in ("0.0.0.0", "::") else bound_host
        self.listen_url = self.public_url or f"http://{adv_host}:{bound_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def register_probe(self, kind: str, target_desc: str, meta: dict = None) -> Tuple[str, str]:
        """Register a unique OAST token and return (token, callback_url)."""
        token = f"ws{uuid.uuid4().hex[:10]}".lower()
        base = self.oast_url or self.listen_url
        if not base:
            raise RuntimeError("OastClient is not configured with an oast_url or listen_addr.")

        if "{{token}}" in base:
            cb_url = base.replace("{{token}}", token)
        else:
            cb_url = f"{base.rstrip('/')}/ws-oast/{token}"

        with self._lock:
            self._probes[token] = {
                "token": token,
                "kind": kind,
                "target_desc": target_desc,
                "callback_url": cb_url,
                "meta": dict(meta or {}),
                "registered_at": time.time(),
            }
        return token, cb_url

    def _record_local_hit(self, token: str, method: str, path: str, remote_addr: str, user_agent: str):
        with self._lock:
            probe = self._probes.get(token)
            if not probe:
                return
            hkey = (token, method, path, remote_addr)
            if hkey in self._seen_hit_keys:
                return
            self._seen_hit_keys.add(hkey)
            self._hits.append({
                "token": token,
                "kind": probe["kind"],
                "target_desc": probe["target_desc"],
                "callback_url": probe["callback_url"],
                "meta": dict(probe["meta"]),
                "remote_addr": remote_addr,
                "hit_detail": f"Inbound HTTP {method} {path} from {remote_addr}" + (
                    f" (UA: {user_agent[:60]})" if user_agent else ""
                ),
            })

    def _poll_external(self):
        if not self.poll_url:
            return
        try:
            with PersistentSession(
                timeout=self.timeout, proxy_url=self.proxy_url, use_cookie_jar=False
            ) as sess:
                resp = sess.request("GET", self.poll_url, follow_redirects=True)
            if resp["status"] != 200:
                return
            body = resp.get("body", "")
            # Scan JSON or plain text response for registered probe tokens
            with self._lock:
                probes_snapshot = dict(self._probes)
            for token, probe in probes_snapshot.items():
                if token in body.lower():
                    with self._lock:
                        hkey = (token, "POLL", self.poll_url)
                        if hkey not in self._seen_hit_keys:
                            self._seen_hit_keys.add(hkey)
                            self._hits.append({
                                "token": token,
                                "kind": probe["kind"],
                                "target_desc": probe["target_desc"],
                                "callback_url": probe["callback_url"],
                                "meta": dict(probe["meta"]),
                                "remote_addr": self.poll_url,
                                "hit_detail": f"External OAST poll matched token '{token}' via {self.poll_url}",
                            })
        except Exception:
            pass

    def poll_hits(self, wait_seconds: float = 0.0, token: str = None) -> List[dict]:
        """Optionally wait briefly for async callbacks, poll external endpoint, and return hits."""
        if wait_seconds > 0:
            time.sleep(min(float(wait_seconds), 5.0))
        self._poll_external()
        with self._lock:
            if token:
                return [dict(h) for h in self._hits if h["token"] == token.lower()]
            return [dict(h) for h in self._hits]

    def close(self):
        """Shut down local OAST HTTP listener cleanly without leaking sockets."""
        srv = self._server
        self._server = None
        if srv is not None:
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass
        thr = self._thread
        self._thread = None
        if thr is not None and thr.is_alive():
            thr.join(timeout=1.0)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
