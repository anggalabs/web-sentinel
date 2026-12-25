"""Out-of-Band Application Security Testing (OAST) client & pure-stdlib listener.

Two zero-dependency callback modes, both strictly opt-in:

1. Built-in local HTTP callback listener (``listen_addr="127.0.0.1:0"`` or
   ``"0.0.0.0:8899"``) with optional ``public_url`` override for
   NAT/tunnel/VPS deployments and offline tests.
2. External, user-configured OAST server (``server_url=...``, legacy alias
   ``oast_url=...``).  There is **no default/third-party server**: nothing is
   contacted and no callback URL is handed to a target until the operator
   explicitly configures a server they control (e.g. their own
   interactsh/Burp Collaborator/webhook-style endpoint).  This module never
   registers an account with any service.

External-server protocol (generic, deliberately minimal)
---------------------------------------------------------
* Callback URL: if ``server_url`` contains ``{{token}}`` (or ``{{probe}}``)
  the placeholder is replaced with a unique per-probe correlation token
  (``ws`` + 10 hex chars), e.g. ``https://{{token}}.oast.example.net`` or
  ``https://oast.example.net/cb/{{token}}``.  Without a placeholder the
  callback is ``<server_url>/ws-oast/<token>``.
* Polling: ``GET <poll_url>`` must return JSON or plain text mentioning the
  correlation token(s) of callbacks received so far.  ``poll_url`` may itself
  contain ``{{token}}`` for per-probe polling.  When ``server_url`` is given
  without a placeholder and no ``poll_url`` is supplied, polling defaults to
  ``<server_url>/poll``; with a placeholder (subdomain style) an explicit
  ``poll_url`` is required, otherwise hits cannot be polled.
* Auth: an optional operator token (``auth_token=`` or, preferably,
  ``auth_token_env="ENV_VAR_NAME"`` so the secret never appears in argv /
  config files) is sent **only** to the poll endpoint, as
  ``Authorization: Bearer <token>`` by default (``auth_header`` /
  ``auth_scheme`` are configurable; empty scheme sends the raw value).  The
  token is never placed in callback URLs (those go to the target), never
  followed across redirects, and is redacted from ``repr``, summaries, hit
  records and error strings.  URLs embedding credentials (userinfo) or the
  auth token itself are rejected.
* Bounds: per-request timeout is clamped to 0.1-30s, ``poll_hits`` waits at
  most ``MAX_POLL_WAIT_SECONDS``, and per-probe polling is capped per call.
"""

import json
import os
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from core.http_client import PersistentSession

TOKEN_RE = re.compile(r"\b(ws[0-9a-f]{10})\b", re.I)
MAX_POLL_WAIT_SECONDS = 10.0
MAX_POLL_TIMEOUT_SECONDS = 30.0
MAX_PER_PROBE_POLLS = 100
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

__all__ = [
    "OastClient",
    "TOKEN_RE",
    "MAX_POLL_WAIT_SECONDS",
    "build_external_oast_client",
    "oast_config_from_env",
    "redact_oast_secret",
]


def redact_oast_secret(text, secret: str = None) -> str:
    """Return ``text`` as a string with ``secret`` (if any) replaced by ``***``."""
    out = "" if text is None else str(text)
    if secret:
        out = out.replace(str(secret), "***")
    return out


def _validate_external_url(url: str, label: str) -> str:
    clean = (url or "").strip()
    if not clean:
        return ""
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in clean):
        raise ValueError(f"OAST {label} contains control characters.")
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"OAST {label} must be an http(s) URL with a host.")
    if parsed.username or parsed.password:
        raise ValueError(
            f"OAST {label} must not embed credentials; pass the token via "
            "auth_token/auth_token_env instead."
        )
    if parsed.fragment:
        raise ValueError(f"OAST {label} must not contain a fragment.")
    try:
        _ = parsed.port
    except ValueError:
        raise ValueError(f"OAST {label} has an invalid port.") from None
    return clean


def _url_origin(url: str) -> str:
    """scheme://host[:port] of ``url`` -- safe for logs (no path/query/secret)."""
    try:
        parsed = urlparse(url or "")
    except Exception:
        return ""
    if not parsed.hostname:
        return ""
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    return f"{parsed.scheme}://{host}" + (f":{port}" if port else "")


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
    """Thread-safe OAST probe registry, callback URL builder, and hit correlator.

    External mode is enabled only by an explicit ``server_url`` (or legacy
    ``oast_url``); see module docstring for the callback/poll protocol and
    the auth-token handling guarantees.
    """

    def __init__(
        self,
        oast_url: str = None,
        poll_url: str = None,
        listen_addr: str = None,
        public_url: str = None,
        proxy_url: str = None,
        timeout: float = 5.0,
        server_url: str = None,
        auth_token: str = None,
        auth_token_env: str = None,
        auth_header: str = "Authorization",
        auth_scheme: str = "Bearer",
        poll_interval: float = 0.25,
    ):
        if server_url and oast_url and str(server_url).strip() != str(oast_url).strip():
            raise ValueError("Pass only one of server_url / oast_url (they are aliases).")
        explicit_server = bool((server_url or "").strip())
        self.server_url = _validate_external_url(server_url or oast_url or "", "server_url")
        self.oast_url = self.server_url  # legacy attribute name
        self.poll_url = _validate_external_url(poll_url or "", "poll_url")
        self.public_url = (public_url or "").strip().rstrip("/")
        self.proxy_url = proxy_url
        try:
            timeout_val = float(timeout)
        except (TypeError, ValueError):
            timeout_val = 5.0
        self.timeout = max(0.1, min(timeout_val, MAX_POLL_TIMEOUT_SECONDS))
        try:
            interval_val = float(poll_interval)
        except (TypeError, ValueError):
            interval_val = 0.25
        self.poll_interval = max(0.05, min(interval_val, 5.0))

        # --- auth token: explicit value wins, else read named env var ------
        self._auth_token = ""
        self.auth_source = "none"  # "explicit" | "env" | "none" (never the value)
        if auth_token:
            self._auth_token = str(auth_token).strip()
            self.auth_source = "explicit"
        elif auth_token_env:
            env_name = str(auth_token_env).strip()
            if not _ENV_NAME_RE.match(env_name):
                raise ValueError("auth_token_env must be a valid environment variable name.")
            env_value = os.environ.get(env_name, "")
            if not env_value.strip():
                raise ValueError(
                    f"OAST auth token environment variable '{env_name}' is not set or empty."
                )
            self._auth_token = env_value.strip()
            self.auth_source = "env"
        if self._auth_token:
            if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in self._auth_token):
                raise ValueError("OAST auth token must not contain whitespace/control characters.")
            if not self.server_url and not self.poll_url:
                raise ValueError("OAST auth token given but no server_url/poll_url configured.")
            # A token embedded in the callback base would be sent to targets.
            if self._auth_token in self.server_url or self._auth_token in self.poll_url:
                raise ValueError("OAST auth token must not be embedded in server_url/poll_url.")
        self.auth_header = str(auth_header or "Authorization").strip()
        if not _HEADER_NAME_RE.match(self.auth_header):
            raise ValueError("auth_header is not a valid HTTP header name.")
        self.auth_scheme = "" if auth_scheme is None else str(auth_scheme).strip()
        if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in self.auth_scheme):
            raise ValueError("auth_scheme must be a single token without whitespace.")

        # Derive the conventional poll endpoint only for the new explicit
        # server_url form without a placeholder; legacy oast_url behaviour
        # (no polling unless poll_url given) is preserved.
        if explicit_server and self.server_url and not self.poll_url:
            if "{{token}}" not in self.server_url and "{{probe}}" not in self.server_url:
                self.poll_url = self.server_url.rstrip("/") + "/poll"

        self._lock = threading.Lock()
        self._probes: Dict[str, dict] = {}
        self._hits: List[dict] = []
        self._seen_hit_keys = set()
        self.last_poll_error = ""

        self._server: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self.listen_url = ""

        if listen_addr:
            self._start_listener(listen_addr)

    # -- introspection (always secret-free) ----------------------------------
    @property
    def enabled(self) -> bool:
        return bool(self.server_url or self.listen_url)

    @property
    def auth_configured(self) -> bool:
        return bool(self._auth_token)

    @property
    def mode(self) -> str:
        if self.server_url and self.listen_url:
            return "external+local"
        if self.server_url:
            return "external"
        if self.listen_url:
            return "local"
        return "disabled"

    def safe_summary(self) -> dict:
        """Log/report-safe description: origins only, never token/path/query."""
        return {
            "enabled": self.enabled,
            "mode": self.mode,
            "server_origin": _url_origin(self.server_url),
            "poll_origin": _url_origin(self.poll_url),
            "poll_configured": bool(self.poll_url),
            "listen_url": self.listen_url,
            "auth_configured": self.auth_configured,
            "auth_source": self.auth_source,
            "timeout": self.timeout,
        }

    def __repr__(self) -> str:
        s = self.safe_summary()
        return (
            f"OastClient(mode={s['mode']!r}, server_origin={s['server_origin']!r}, "
            f"poll_configured={s['poll_configured']}, "
            f"auth_configured={s['auth_configured']}, auth_source={s['auth_source']!r})"
        )

    def _redact(self, text) -> str:
        return redact_oast_secret(text, self._auth_token)

    # -- local listener -------------------------------------------------------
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

    # -- probes & hits ---------------------------------------------------------
    def register_probe(self, kind: str, target_desc: str, meta: dict = None) -> Tuple[str, str]:
        """Register a unique OAST probe and return (correlation_token, callback_url).

        The callback URL contains only the per-probe correlation token; the
        operator auth token is never included.
        """
        base = self.server_url or self.listen_url
        if not base:
            raise RuntimeError("OastClient is not configured with a server_url or listen_addr.")
        with self._lock:
            for _ in range(100):
                token = f"ws{uuid.uuid4().hex[:10]}".lower()
                if token not in self._probes:
                    break
            else:  # pragma: no cover - astronomically unlikely
                raise RuntimeError("Could not allocate a unique OAST probe token.")
            if "{{token}}" in base or "{{probe}}" in base:
                cb_url = base.replace("{{token}}", token).replace("{{probe}}", token)
            else:
                cb_url = f"{base.rstrip('/')}/ws-oast/{token}"
            self._probes[token] = {
                "token": token,
                "kind": kind,
                "target_desc": target_desc,
                "callback_url": cb_url,
                "meta": dict(meta or {}),
                "registered_at": time.time(),
            }
        return token, cb_url

    def _record_hit(self, token: str, remote_addr: str, hit_detail: str, dedupe_key):
        with self._lock:
            probe = self._probes.get(token)
            if not probe or dedupe_key in self._seen_hit_keys:
                return False
            self._seen_hit_keys.add(dedupe_key)
            self._hits.append({
                "token": token,
                "kind": probe["kind"],
                "target_desc": probe["target_desc"],
                "callback_url": probe["callback_url"],
                "meta": dict(probe["meta"]),
                "remote_addr": self._redact(remote_addr),
                "hit_detail": self._redact(hit_detail),
            })
            return True

    def _record_local_hit(self, token: str, method: str, path: str, remote_addr: str, user_agent: str):
        self._record_hit(
            token,
            remote_addr,
            f"Inbound HTTP {method} {path} from {remote_addr}" + (
                f" (UA: {user_agent[:60]})" if user_agent else ""
            ),
            (token, method, path, remote_addr),
        )

    # -- external polling ------------------------------------------------------
    def _poll_headers(self) -> dict:
        if not self._auth_token:
            return {}
        value = f"{self.auth_scheme} {self._auth_token}" if self.auth_scheme else self._auth_token
        return {self.auth_header: value}

    @staticmethod
    def _extract_poll_tokens(body: str) -> Dict[str, str]:
        """Map correlation token -> remote addr (best effort) from a poll body.

        Handles plain text and JSON (nested dicts/lists; a dict mentioning a
        token may also carry remote-address/ip/source fields).  The body
        itself is never stored.
        """
        found: Dict[str, str] = {}
        if not body:
            return found
        for match in TOKEN_RE.finditer(body):
            found.setdefault(match.group(1).lower(), "")
        stripped = body.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                data = json.loads(body)
            except Exception:
                data = None
            if data is not None:
                budget = [5000]

                def walk(node, depth):
                    if depth > 6 or budget[0] <= 0:
                        return
                    budget[0] -= 1
                    if isinstance(node, dict):
                        blob = " ".join(str(v) for v in node.values() if isinstance(v, (str, int)))
                        remote = ""
                        for key in ("remote-address", "remote_address", "remote_addr",
                                    "remote-ip", "source-ip", "source_ip", "ip", "from"):
                            if node.get(key):
                                remote = str(node[key])[:120]
                                break
                        for match in TOKEN_RE.finditer(blob):
                            tok = match.group(1).lower()
                            if remote and not found.get(tok):
                                found[tok] = remote
                        for value in node.values():
                            walk(value, depth + 1)
                    elif isinstance(node, list):
                        for value in node:
                            walk(value, depth + 1)

                walk(data, 0)
        return found

    def _poll_once(self, url: str) -> Dict[str, str]:
        """One bounded poll request; returns token->remote map ({} on error)."""
        try:
            with PersistentSession(
                timeout=self.timeout, proxy_url=self.proxy_url, use_cookie_jar=False
            ) as sess:
                resp = sess.request(
                    "GET",
                    url,
                    headers=self._poll_headers() or None,
                    # Never forward the auth header across a redirect.
                    follow_redirects=not self._auth_token,
                )
        except Exception as exc:
            self.last_poll_error = self._redact(f"{type(exc).__name__}: {exc}")[:200]
            return {}
        if resp.get("status") != 200:
            self.last_poll_error = f"poll endpoint returned HTTP {resp.get('status')}"
            return {}
        self.last_poll_error = ""
        return self._extract_poll_tokens(resp.get("body", "") or "")

    def _poll_external(self, token: str = None):
        if not self.poll_url:
            return
        with self._lock:
            probes_snapshot = dict(self._probes)
            already_hit = {h["token"] for h in self._hits}
        if token:
            wanted = {token.lower(): probes_snapshot[token.lower()]} \
                if token.lower() in probes_snapshot else {}
        else:
            wanted = probes_snapshot
        if not wanted:
            return

        if "{{token}}" in self.poll_url or "{{probe}}" in self.poll_url:
            urls = []
            for tok in list(wanted)[:MAX_PER_PROBE_POLLS]:
                if tok in already_hit and not token:
                    continue
                urls.append(self.poll_url.replace("{{token}}", tok).replace("{{probe}}", tok))
        else:
            urls = [self.poll_url]

        origin = _url_origin(self.poll_url)
        for url in urls:
            for tok, remote in self._poll_once(url).items():
                if tok not in wanted:
                    continue
                self._record_hit(
                    tok,
                    remote or origin,
                    f"External OAST callback correlated via poll endpoint {origin}",
                    (tok, "POLL", origin),
                )

    def poll_hits(self, wait_seconds: float = 0.0, token: str = None) -> List[dict]:
        """Poll for callbacks, optionally waiting (bounded) for async hits.

        With ``token`` set, returns as soon as that probe correlates; without
        it, waits the full (capped) duration so batch probes can all land.
        """
        try:
            wait = float(wait_seconds or 0.0)
        except (TypeError, ValueError):
            wait = 0.0
        wait = max(0.0, min(wait, MAX_POLL_WAIT_SECONDS))
        deadline = time.monotonic() + wait

        while True:
            self._poll_external(token=token)
            with self._lock:
                hits = [dict(h) for h in self._hits
                        if not token or h["token"] == token.lower()]
            if token and hits:
                return hits
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return hits
            time.sleep(min(self.poll_interval if self.poll_url else remaining, remaining))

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


def build_external_oast_client(
    server_url: str = None,
    poll_url: str = None,
    auth_token: str = None,
    auth_token_env: str = None,
    proxy_url: str = None,
    timeout: float = 5.0,
    poll_interval: float = 0.25,
) -> Optional[OastClient]:
    """Build an external OAST client, or ``None`` when no server is configured.

    Coordinator/CLI wiring helper: feature stays fully off (no third-party
    contact) until the operator supplies ``server_url``.  Supplying a token
    without a server is a configuration error, not silently ignored.
    """
    if not (server_url or "").strip():
        if auth_token or auth_token_env or poll_url:
            raise ValueError("OAST poll/token options require an explicit --oast-server URL.")
        return None
    return OastClient(
        server_url=server_url,
        poll_url=poll_url,
        auth_token=auth_token,
        auth_token_env=auth_token_env,
        proxy_url=proxy_url,
        timeout=timeout,
        poll_interval=poll_interval,
    )


def oast_config_from_env(env=None, prefix: str = "WEBSENTINEL_OAST_") -> Optional[dict]:
    """Return ``OastClient`` kwargs from ``<prefix>SERVER/POLL_URL/TOKEN[_ENV]``.

    Returns ``None`` when no server is configured in the environment.  The
    returned dict may contain the token value (from ``<prefix>TOKEN``); do not
    log it -- prefer ``<prefix>TOKEN_ENV=<name>`` so only the variable name
    travels through config.
    """
    source = os.environ if env is None else env
    server = (source.get(prefix + "SERVER") or source.get(prefix + "URL") or "").strip()
    if not server:
        return None
    cfg = {"server_url": server}
    poll = (source.get(prefix + "POLL_URL") or "").strip()
    if poll:
        cfg["poll_url"] = poll
    token = (source.get(prefix + "TOKEN") or "").strip()
    token_env = (source.get(prefix + "TOKEN_ENV") or "").strip()
    if token:
        cfg["auth_token"] = token
    elif token_env:
        cfg["auth_token_env"] = token_env
    return cfg
