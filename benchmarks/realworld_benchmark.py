#!/usr/bin/env python3
"""
Real-World Benchmark Validation Harness for Web-Sentinel (Pure Stdlib).

Evaluates Web-Sentinel against external real-world vulnerable applications
(OWASP Juice Shop, OWASP crAPI, DVWA) via `--url`, AND includes faithful
pure-stdlib offline behavioral replicas (`--offline`, default when `--url` is
omitted) so CI, Windows, and Termux can verify real-world Precision, Recall,
F1, and False-Positive Trap Suppression without Docker or internet access.

Three clearly separated modes (never conflated in the report):
  * ``offline-replica`` (default): replica server + replica ground truth.
  * ``local-live`` (``--local-live``): the same lightweight replica app is
    started on an ephemeral 127.0.0.1 port and then scanned through the
    exact live harness path (``--url`` code path, explicit primary/secondary
    auth profiles). This validates live plumbing + scoring end to end on
    localhost; it is NOT an upstream Juice Shop/DVWA/crAPI run and is
    reported as ``target_kind="local-live-replica"``,
    ``upstream_validated=False``.
  * ``live`` (``--url``): a user-supplied target, e.g. your own Docker
    Juice Shop/DVWA/crAPI. This harness never starts Docker.

Usage:
    python benchmarks/realworld_benchmark.py --suite all --min-critical-recall 100
    python benchmarks/realworld_benchmark.py --suite all --local-live --min-critical-recall 100
    python benchmarks/realworld_benchmark.py --suite juiceshop --url http://127.0.0.1:3000 \
        --auth-profile primary.json --auth-profile-secondary secondary.json \
        --min-critical-recall 80 --json reports/juice-live.json \
        --json-summary reports/juice-live-summary.json
    python benchmarks/realworld_benchmark.py --suite crapi --url http://127.0.0.1:8888 \
        --auth-profile primary.json --auth-profile-secondary secondary.json \
        --min-critical-recall 80 --json reports/crapi-live.json

Every expected/trap case carries the severity the scanner assigns to that
finding class, so the scorecard also reports critical-only and
high+critical Precision/Recall/F1 next to the overall metrics.
`--min-critical-recall` (default: 80) exits non-zero when critical recall
falls below the gate; use 100 for the deterministic offline/local-live
replicas. The JSON report carries a compact ``summary`` (per suite, per
severity band, missed expected cases, false-positive traps); the same
summary alone can be written with ``--json-summary``. See ``--help`` for
copy-paste Docker commands to run Juice Shop/DVWA/crAPI yourself plus
auth-profile examples for each. Live mode sends non-destructive DAST and
BFLA write probes, so only point it at your own instance or another
explicitly authorized target. Replica suites model each application's
characteristic vulnerability classes with app-style routes; they are not
byte-faithful upstream copies, and a live upstream run may legitimately
score lower where routes, parameter names, security level, or auth flows
differ from the replica.
"""

import argparse
import base64
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from core.auth import authenticate_session, load_auth_profile  # noqa: E402
from core.coverage import assess_scan_coverage  # noqa: E402
from core.http_client import HttpTelemetry, PersistentSession, normalize_url  # noqa: E402
from core.reporter import Reporter  # noqa: E402
from core.ui import (  # noqa: E402
    Colors,
    configure_ui,
    print_info,
    print_kv_panel,
    print_success,
    print_table,
    print_warning,
    style,
)
from modules.api_audit import run_api_discovery  # noqa: E402
from modules.auth_audit import run_auth_audit  # noqa: E402
from modules.crawler import run_web_crawler  # noqa: E402
from modules import dast_scanner as _dast_module  # noqa: E402
from modules.dast_scanner import XSS_CANARY, run_dast_audit  # noqa: E402
from modules.fuzzer import run_directory_fuzzer  # noqa: E402
from modules.headers_tech import analyze_headers_and_tech  # noqa: E402
from modules.misconfigs import run_misconfig_auditor  # noqa: E402
from modules.templates_scanner import run_template_scanner  # noqa: E402


def _make_runtime_jwt(alg: str, payload: dict, sig: str = "demoSigValue123456") -> str:
    """Dynamically assemble synthetic test JWT at runtime (never embeds static tokens)."""
    hdr = base64.urlsafe_b64encode(
        json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    pld = base64.urlsafe_b64encode(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).decode("ascii").rstrip("=")
    return f"{hdr}.{pld}.{sig}"


def _start_server(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


# =====================================================================================
# Suite 1 Offline Behavioral Replica: OWASP Juice Shop (Angular + Express + SQLite)
# =====================================================================================

_JS_SPA_SHELL = (
    "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
    "<title>OWASP Juice Shop</title></head>"
    "<body><app-root ng-version='18.0.0'></app-root>"
    "<a href='/search?q=apple'>Search</a>"
    "<a href='/search-safe?q=apple'>Safe search</a>"
    "<a href='/rest/basket/101'>Basket</a>"
    "<a href='/api/Users'>Users</a>"
    "<a href='/profile/image?image_url=https://example.com/a.png'>Profile image</a>"
    "<form method='POST' enctype='multipart/form-data' action='/file-upload'>"
    "<input type='file' name='file'><input type='submit' value='Upload complaint'>"
    "</form>"
    "<script src='/main.js'></script></body></html>"
)

_JS_MAIN_BUNDLE = (
    "class ProductService{"
    "search(t){return this.http.get(`${this.hostServer}/rest/products/search?q=${t}`);}"
    "whoAmI(){return this.http.get('/rest/user/whoami');}"
    "}"
)

_JS_SWAGGER_INIT = (
    "window.onload = function() {\n"
    '  var options = {"swaggerDoc": '
    + json.dumps({
        "openapi": "3.0.0",
        "servers": [{"url": "/b2b/v2"}],
        "info": {"version": "2.0.0", "title": "NextGen B2B API"},
        "paths": {
            "/users": {
                "post": {
                    "summary": "Register user",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "email": {"type": "string", "example": "new@juice-sh.op"},
                                        "password": {"type": "string", "example": "demo-pass"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"201": {"description": "created"}},
                }
            },
            "/orders": {
                "post": {
                    "summary": "Create B2B order",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"cid": {"type": "string", "example": "c-1"}},
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "ok"}},
                }
            }
        },
    })
    + "};\n};\n"
)

_JS_GQL_SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {
                "name": "Query",
                "fields": [
                    {
                        "name": "me",
                        "args": [],
                        "type": {"kind": "OBJECT", "name": "Profile", "ofType": None},
                    },
                    {
                        "name": "user",
                        "args": [
                            {
                                "name": "id",
                                "defaultValue": None,
                                "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None}},
                            }
                        ],
                        "type": {"kind": "OBJECT", "name": "Profile", "ofType": None},
                    },
                ],
            },
            "mutationType": None,
            "types": [
                {
                    "name": "Profile",
                    "kind": "OBJECT",
                    "enumValues": None,
                    "inputFields": None,
                    "fields": [
                        {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "Int", "ofType": None}},
                        {"name": "email", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                        {"name": "role", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                    ],
                },
                {"name": "Int", "kind": "SCALAR", "fields": None, "enumValues": None, "inputFields": None},
                {"name": "String", "kind": "SCALAR", "fields": None, "enumValues": None, "inputFields": None},
            ],
        }
    }
}


class _JuiceShopBehavioralHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    _uploads = {}

    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8", extra: dict = None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Access-Control-Allow-Origin", "*")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _bearer(self) -> str:
        auth = self.headers.get("Authorization", "")
        return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

    def _user(self) -> str:
        """Resolve bearer to a user; JWT payload ``sub`` is trusted without
        signature verification (alg:none / tampered-signature bypass)."""
        tok = self._bearer()
        if tok == "tok-alice":
            return "alice"
        if tok == "tok-bob":
            return "bob"
        parts = tok.split(".")
        if len(parts) == 3:
            try:
                padded = parts[1] + "=" * (-len(parts[1]) % 4)
                payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
            except Exception:
                return ""
            sub = str(payload.get("sub") or "") if isinstance(payload, dict) else ""
            if sub in ("alice", "bob"):
                return sub
        return ""

    def do_HEAD(self):
        self.do_GET()

    def do_OPTIONS(self):
        self._send(200, "", "text/plain", {"Allow": "GET, POST, OPTIONS"})

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        qs = parse_qs(parsed.query)

        if path == "/":
            self._send(200, _JS_SPA_SHELL)
            return
        if path == "/main.js":
            self._send(200, _JS_MAIN_BUNDLE, "application/javascript; charset=utf-8")
            return
        if path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /ftp\n", "text/plain; charset=utf-8")
            return
        if path == "/.well-known/security.txt":
            self._send(200, "Contact: mailto:security@juice-sh.op\n", "text/plain; charset=utf-8")
            return
        if path in ("/ftp", "/ftp/"):
            self._send(
                200,
                "<!DOCTYPE html><html><head><title>listing directory /ftp</title></head>"
                "<body><h1>/ftp</h1><a href='/ftp/legal.md'>legal.md</a></body></html>",
            )
            return
        if path == "/ftp/legal.md":
            self._send(200, "# Legal Info\n", "text/markdown")
            return
        if path == "/metrics":
            self._send(
                200,
                "# HELP process_cpu_user_seconds_total Total user CPU time.\n"
                "# TYPE process_cpu_user_seconds_total counter\n"
                "process_cpu_user_seconds_total 1.24\n",
                "text/plain; version=0.0.4",
            )
            return
        if path == "/api-docs/swagger-ui-init.js":
            self._send(200, _JS_SWAGGER_INIT, "application/javascript; charset=utf-8")
            return
        if path == "/rest/products/search":
            q = (qs.get("q") or [""])[0]
            if "'" in q and ")" in q:
                self._send(500, "<html><head><title>Error: SQLITE_ERROR: near \")\": syntax error</title></head></html>")
            else:
                self._send(200, json.dumps({"status": "success", "data": []}), "application/json")
            return
        if path == "/rest/user/whoami":
            # Properly isolated per user (FP trap for access-control replay).
            user = self._user()
            if user == "alice":
                self._send(200, json.dumps({"user": {"id": 101, "email": "alice@juice-sh.op"}}), "application/json")
            elif user == "bob":
                self._send(200, json.dumps({"user": {"id": 202, "email": "bob@juice-sh.op"}}), "application/json")
            else:
                self._send(401, json.dumps({"error": "Unauthorized"}), "application/json")
            return
        if path == "/search":
            # Vulnerable reflected XSS: q is echoed unescaped into HTML.
            q = (qs.get("q") or [""])[0]
            self._send(200, f"<html><body><h1>Search results for {q}</h1></body></html>")
            return
        if path == "/search-safe":
            # FP trap: q is HTML-escaped before reflection.
            q = (qs.get("q") or [""])[0]
            escaped = q.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            self._send(200, f"<html><body><h1>Search results for {escaped}</h1></body></html>")
            return
        if path in ("/rest/basket/101", "/rest/basket/202"):
            # Vulnerable BOLA: any authenticated user reads Alice's basket 101.
            if not self._user():
                self._send(401, json.dumps({"error": "Unauthorized"}), "application/json")
            elif path.endswith("/101"):
                self._send(200, json.dumps({"id": 101, "owner": "alice@juice-sh.op", "total": 42.5}), "application/json")
            else:
                self._send(200, json.dumps({"id": 202, "owner": "bob@juice-sh.op", "total": 9.9}), "application/json")
            return
        if path == "/api/Users":
            # Excessive data exposure: customer role lists every user incl.
            # credential material (classic Juice Shop /api/Users leak).
            if not self._user():
                self._send(401, json.dumps({"error": "Unauthorized"}), "application/json")
            else:
                self._send(200, json.dumps({"data": [
                    {"id": 101, "email": "alice@juice-sh.op", "role": "customer",
                     "password_hash": "alice-demo-hash-value", "totp_secret": "alice-demo-totp-value"},
                    {"id": 202, "email": "bob@juice-sh.op", "role": "customer",
                     "password_hash": "bob-demo-hash-value", "totp_secret": "bob-demo-totp-value"},
                ]}), "application/json")
            return
        if path == "/profile/image":
            # Vulnerable SSRF: server fetches caller-supplied image URL.
            image_url = (qs.get("image_url") or [""])[0]
            if "169.254.169.254" in image_url:
                self._send(200, "ami-id\ninstance-id\nhostname\n", "text/plain; charset=utf-8")
            elif image_url:
                self._send(200, json.dumps({"fetched": True, "content_type": "image/png"}), "application/json")
            else:
                self._send(400, json.dumps({"error": "image_url required"}), "application/json")
            return
        if path.startswith("/uploads/"):
            stored = type(self)._uploads.get(os.path.basename(path))
            if stored is None:
                self._send(404, "Not found", "text/plain")
            else:
                self._send(200, stored, "text/plain; charset=utf-8")
            return
        # Angular SPA catch-all fallback (FP trap for /.env, /.aws/credentials, etc.)
        self._send(200, _JS_SPA_SHELL)

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 32768)).decode("utf-8", "replace") if length else ""

        if parsed.path == "/file-upload":
            # Vulnerable unrestricted complaint file upload (any extension,
            # stored verbatim and served back under /uploads/<filename>).
            match = re.search(r'filename="([^"]+)"', raw)
            filename = os.path.basename(match.group(1)) if match else "upload.bin"
            type(self)._uploads[filename] = raw
            self._send(200, json.dumps({"filename": filename, "url": f"/uploads/{filename}"}), "application/json")
            return
        if parsed.path == "/b2b/v2/users":
            # Vulnerable mass assignment: arbitrary JSON fields (incl. a
            # benign marker) are bound onto the created user and echoed.
            try:
                body = json.loads(raw or "{}")
            except Exception:
                body = {}
            if not isinstance(body, dict):
                body = {}
            created = {"id": 303, "email": "new@juice-sh.op", "role": "customer"}
            created.update({k: v for k, v in body.items() if v is not None})
            created["role"] = "customer"
            self._send(201, json.dumps(created), "application/json")
            return
        if parsed.path == "/b2b/v2/orders":
            # Vulnerable BFLA: any authenticated customer creates B2B orders.
            if self._user():
                self._send(200, json.dumps({"created": True}), "application/json")
            else:
                self._send(401, json.dumps({"error": "Unauthorized"}), "application/json")
            return
        if parsed.path == "/graphql":
            if "__schema" in raw:
                self._send(200, json.dumps(_JS_GQL_SCHEMA), "application/json")
                return
            if "__ws_nonexistent_field_probe" in raw:
                self._send(200, json.dumps({"errors": [{"message": "Cannot query field"}]}), "application/json")
                return
            if raw.lstrip().startswith("["):
                self._send(200, json.dumps([{"data": {"__typename": "Query"}}]), "application/json")
                return
            try:
                q_str = json.loads(raw).get("query", "")
            except Exception:
                q_str = ""
            if not self._user():
                self._send(401, json.dumps({"errors": [{"message": "Unauthorized"}]}), "application/json")
                return
            # Properly isolated `me`: returns caller's own profile (must NOT trigger BOLA FP!)
            if "me" in q_str and "user(" not in q_str:
                prof = {"id": 101, "email": "alice@juice-sh.op", "role": "customer"} if self._user() == "alice" else {"id": 202, "email": "bob@juice-sh.op", "role": "customer"}
                self._send(200, json.dumps({"data": {"me": prof}}), "application/json")
                return
            # Vulnerable `user(id: Int!)`: any authenticated user can fetch user 101 (argument-aware GraphQL BOLA!)
            if "user(id: 101)" in q_str:
                self._send(200, json.dumps({"data": {"user": {"id": 101, "email": "alice@juice-sh.op", "role": "customer"}}}), "application/json")
                return
            self._send(200, json.dumps({"data": {}}), "application/json")
            return
        self._send(404, "Not found", "text/plain")


# =====================================================================================
# Suite 2 Offline Behavioral Replica: OWASP crAPI
# (OpenAPI + BOLA + BFLA/mass-assignment surface + BOPLA + JWT signature bypass
#  + injection + SSRF + post-logout token replay; crAPI-style routes modelling
#  the upstream vulnerability classes, not a byte-faithful upstream copy)
# =====================================================================================

_CRAPI_OPENAPI = {
    "openapi": "3.0.3",
    "info": {"title": "crAPI Identity & Workshop API", "version": "1.0.0"},
    "paths": {
        "/identity/api/v2/vehicle": {
            "get": {"summary": "List user vehicles", "responses": {"200": {"description": "ok"}}}
        },
        "/identity/api/v2/vehicle/{vehicleId}": {
            "get": {"summary": "Vehicle details", "responses": {"200": {"description": "ok"}}}
        },
        "/identity/api/v2/admin/videos": {
            "put": {
                "summary": "Update video metadata (admin only)",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"videoName": {"type": "string", "example": "demo"}},
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/identity/api/v2/user/dashboard": {
            "get": {"summary": "User dashboard", "responses": {"200": {"description": "ok"}}}
        },
        "/identity/api/v2/user/profile": {
            "get": {"summary": "User profile (sensitive fields redacted)", "responses": {"200": {"description": "ok"}}}
        },
        "/identity/api/v2/user/avatar": {
            "get": {
                "summary": "Fetch remote avatar image by URL",
                "parameters": [
                    {"name": "image_url", "in": "query", "schema": {"type": "string"}}
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/workshop/api/shop/orders": {
            "get": {"summary": "List user orders", "responses": {"200": {"description": "ok"}}}
        },
        "/workshop/api/shop/orders/{orderId}": {
            "get": {"summary": "Order details", "responses": {"200": {"description": "ok"}}},
            "put": {
                "summary": "Update order (status is server-controlled)",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "status": {"type": "string", "example": "delivered"},
                                    "quantity": {"type": "integer", "example": 1},
                                },
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            },
        },
        "/workshop/api/mechanic/search": {
            "get": {
                "summary": "Search mechanics by code",
                "parameters": [
                    {"name": "mechanic_code", "in": "query", "schema": {"type": "string"}}
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/workshop/api/mechanic/report-preview": {
            "get": {
                "summary": "Preview mechanic report callback",
                "parameters": [
                    {"name": "callback_url", "in": "query", "schema": {"type": "string"}}
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/identity/api/v2/admin/users/{userId}": {
            "put": {
                "summary": "Update user (admin only, role is server-controlled)",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "name": {"type": "string", "example": "Alice Demo"},
                                    "role": {"type": "string", "example": "user"},
                                },
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
    },
}


class _CrApiBehavioralHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    _tokens_alice = set()
    _tokens_bob = set()
    _polluted_defaults = {}
    _uploads = {}

    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, body: str, ctype: str = "application/json"):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _bearer(self) -> str:
        auth = self.headers.get("Authorization", "")
        return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

    def _user(self) -> str:
        """Resolve the bearer token to a username ("" when unauthenticated).

        Vulnerable JWT verification: the payload ``sub`` claim is trusted
        without checking the signature, so ``alg:none`` and
        tampered-signature tokens naming a known subject are accepted
        (critical JWT signature bypass). Unknown subjects stay rejected.
        """
        tok = self._bearer()
        if tok in type(self)._tokens_alice:
            return "alice"
        if tok in type(self)._tokens_bob:
            return "bob"
        parts = tok.split(".")
        if len(parts) == 3:
            try:
                padded = parts[1] + "=" * (-len(parts[1]) % 4)
                payload = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
            except Exception:
                return ""
            sub = str(payload.get("sub") or "") if isinstance(payload, dict) else ""
            if sub in ("alice", "bob"):
                return sub
        return ""

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 16384)).decode("utf-8", "replace") if length else "{}"
        if parsed.path == "/identity/api/auth/login":
            data = json.loads(raw or "{}")
            email = data.get("email", "")
            if email == "alice@crapi.local":
                tok = _make_runtime_jwt("HS256", {"sub": "alice", "role": "user", "exp": int(time.time()) + 3600})
                type(self)._tokens_alice.add(tok)
                self._send(200, json.dumps({"token": tok}))
                return
            if email == "bob@crapi.local":
                tok = _make_runtime_jwt("HS256", {"sub": "bob", "role": "user", "exp": int(time.time()) + 3600})
                type(self)._tokens_bob.add(tok)
                self._send(200, json.dumps({"token": tok}))
                return
            self._send(401, json.dumps({"message": "Invalid credentials"}))
            return
        if parsed.path == "/identity/api/auth/logout":
            # Vulnerable stateless logout: returns 200 without revoking token (CWE-613 post-logout replay!)
            self._send(200, json.dumps({"message": "logged out"}))
            return
        if parsed.path == "/identity/api/v2/user/profile/picture":
            # Vulnerable unrestricted file upload: any extension is stored
            # verbatim and served back under /uploads/<filename>.
            if not self._user():
                self._send(401, json.dumps({"error": "unauthorized"}))
                return
            match = re.search(r'filename="([^"]+)"', raw)
            filename = os.path.basename(match.group(1)) if match else "upload.bin"
            type(self)._uploads[filename] = raw
            self._send(200, json.dumps({"filename": filename, "url": f"/uploads/{filename}"}))
            return
        self._send(404, json.dumps({"error": "not found"}))

    def do_PUT(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 16384)).decode("utf-8", "replace") if length else ""
        user = self._user()
        if parsed.path == "/identity/api/v2/admin/videos":
            # Vulnerable BFLA: any authenticated user (including secondary Bob) can invoke admin PUT
            if user:
                self._send(200, json.dumps({"updated": True}))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if parsed.path.startswith("/workshop/api/shop/orders/"):
            # Vulnerable BFLA / mass-assignment surface: any authenticated
            # user can PUT another user's order, including the
            # server-controlled `status` field from the request body.
            if user:
                self._send(200, json.dumps({"updated": True, "status": "delivered"}))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if parsed.path.startswith("/identity/api/v2/admin/users/"):
            # Vulnerable mass assignment + prototype pollution: arbitrary
            # JSON fields are bound onto the user object, and a __proto__
            # object is merged into shared defaults that later fresh
            # objects inherit. Any authenticated user may call it (BFLA).
            if not user:
                self._send(401, json.dumps({"error": "unauthorized"}))
                return
            try:
                body = json.loads(raw or "{}")
            except Exception:
                body = {}
            if not isinstance(body, dict):
                body = {}
            proto = body.get("__proto__")
            if isinstance(proto, dict):
                for key, value in proto.items():
                    if value is None:
                        type(self)._polluted_defaults.pop(key, None)
                    else:
                        type(self)._polluted_defaults[key] = value
            bound = {
                key: value for key, value in body.items()
                if key not in ("__proto__", "constructor") and value is not None
            }
            result = {"id": "user-101", "name": "Alice Demo", "role": "user"}
            result.update(type(self)._polluted_defaults)
            result.update(bound)
            result["name"] = "Alice Demo"
            result["role"] = "user"
            self._send(200, json.dumps(result))
            return
        self._send(404, json.dumps({"error": "not found"}))

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        qs = parse_qs(parsed.query)
        user = self._user()

        if path == "/":
            self._send(
                200,
                "<html><body><h1>crAPI Portal</h1>"
                "<form method='POST' enctype='multipart/form-data' "
                "action='/identity/api/v2/user/profile/picture'>"
                "<input type='file' name='picture'>"
                "<input type='submit' value='Upload'>"
                "</form></body></html>",
                "text/html; charset=utf-8",
            )
            return
        if path == "/openapi.json":
            self._send(200, json.dumps(_CRAPI_OPENAPI), "application/json")
            return
        if path.startswith("/uploads/"):
            stored = type(self)._uploads.get(os.path.basename(path))
            if stored is None:
                self._send(404, json.dumps({"error": "not found"}))
            else:
                self._send(200, stored, "text/plain; charset=utf-8")
            return
        if path == "/identity/api/v2/vehicle":
            if user == "alice":
                self._send(200, json.dumps([{"id": "veh-9001", "vin": "VINALICE9001"}]))
            elif user == "bob":
                self._send(200, json.dumps([{"id": "veh-9002", "vin": "VINBOB9002"}]))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if path == "/identity/api/v2/vehicle/veh-9001":
            # Vulnerable BOLA: secondary user Bob can read Alice's vehicle object!
            if user:
                self._send(200, json.dumps({"id": "veh-9001", "owner": "alice@crapi.local", "vin": "VINALICE9001"}))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if path == "/workshop/api/shop/orders":
            if user == "alice":
                self._send(200, json.dumps([{"id": "ord-7001", "item": "brake pads", "status": "pending"}]))
            elif user == "bob":
                self._send(200, json.dumps([{"id": "ord-7002", "item": "oil filter", "status": "pending"}]))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if path == "/workshop/api/shop/orders/ord-7001":
            # Vulnerable BOLA: secondary user Bob can read Alice's order object!
            if user:
                self._send(200, json.dumps({"id": "ord-7001", "owner": "alice@crapi.local", "item": "brake pads", "status": "pending"}))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if path == "/identity/api/v2/user/dashboard":
            # Properly isolated per user (FP trap: must NOT flag Alice/Bob
            # differential!), but excessively exposes credential material
            # in the JSON payload (API3:2023 BOPLA / excessive data exposure).
            if user == "alice":
                self._send(200, json.dumps({
                    "user": "alice", "email": "alice@crapi.local", "balance": 1200,
                    "password_hash": "alice-demo-hash-value", "totp_secret": "alice-demo-totp-value",
                }))
            elif user == "bob":
                self._send(200, json.dumps({
                    "user": "bob", "email": "bob@crapi.local", "balance": 50,
                    "password_hash": "bob-demo-hash-value", "totp_secret": "bob-demo-totp-value",
                }))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if path == "/identity/api/v2/user/profile":
            # Correctly redacted sensitive fields (FP trap: BOPLA scanner
            # must NOT flag redacted/masked placeholder values).
            if user:
                self._send(200, json.dumps({
                    "user": user, "email": f"{user}@crapi.local",
                    "password_hash": "redacted", "totp_secret": "********",
                }))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if path == "/workshop/api/mechanic/search":
            # Public mechanic search (FP trap for access-control replay),
            # but the code lookup leaks a NoSQL/ORM error on quote probes
            # (critical error-based injection).
            code = (qs.get("mechanic_code") or [""])[0]
            if "'" in code or '"' in code:
                self._send(500, json.dumps({
                    "error": "MongoError: unknown operator in mechanic lookup",
                }))
            else:
                self._send(200, json.dumps({"mechanics": [{"code": "MECH1", "name": "Demo Mechanic"}]}))
            return
        if path == "/identity/api/v2/user/avatar":
            # Vulnerable SSRF: the server fetches an arbitrary caller URL
            # and returns the body, including cloud metadata responses.
            image_url = (qs.get("image_url") or [""])[0]
            if "169.254.169.254" in image_url:
                self._send(200, "ami-id\ninstance-id\nhostname\n", "text/plain; charset=utf-8")
            elif image_url:
                self._send(200, json.dumps({"fetched": True, "content_type": "image/png"}))
            else:
                self._send(400, json.dumps({"error": "image_url required"}))
            return
        if path == "/workshop/api/mechanic/report-preview":
            # FP trap: static documentation text naming cloud-metadata keys
            # for every callback URL, including the SSRF baseline probe.
            # A causal SSRF check must NOT flag this as metadata exposure.
            self._send(
                200,
                "Report preview. Supported metadata keys: ami-id, instance-id.\n",
                "text/plain; charset=utf-8",
            )
            return
        self._send(404, json.dumps({"error": "not found"}))


# =====================================================================================
# Suite 3 Offline Behavioral Replica: DVWA (Multi-Step CSRF Login + Fixation + DAST/CSRF)
# =====================================================================================

class _DvwaBehavioralHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    _authenticated_sids = set()
    _csrf_tokens = {}
    _uploads = {}
    _stored_xss = []
    _lock = threading.Lock()
    _seq = 0

    def log_message(self, fmt, *args):
        return

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8", extra: dict = None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _cookie_sid(self) -> str:
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == "PHPSESSID":
                    return v.strip()
        return ""

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        qs = parse_qs(parsed.query)
        sid = self._cookie_sid()

        if path == "/login.php":
            extra = {}
            if not sid:
                with type(self)._lock:
                    type(self)._seq += 1
                    sid = f"dvwasess{type(self)._seq:04d}abcdef"
                extra["Set-Cookie"] = f"PHPSESSID={sid}; Path=/; HttpOnly"
            tok = f"tok_{sid[-6:]}"
            type(self)._csrf_tokens[sid] = tok
            html = (
                "<html><body><h1>DVWA Login</h1>"
                "<form method='POST' action='/login.php'>"
                "<input type='text' name='username'>"
                "<input type='password' name='password'>"
                f"<input type='hidden' name='user_token' value='{tok}'>"
                "</form></body></html>"
            )
            self._send(200, html, extra=extra)
            return

        if path == "/":
            extra = {}
            if not sid:
                with type(self)._lock:
                    type(self)._seq += 1
                    sid = f"dvwasess{type(self)._seq:04d}abcdef"
                extra["Set-Cookie"] = f"PHPSESSID={sid}; Path=/; HttpOnly"
            html = (
                "<html><body><h1>DVWA Home</h1>"
                "<a href='/vulnerabilities/xss_r/?name=guest'>Reflected XSS</a>"
                "<a href='/vulnerabilities/sqli/?id=1'>SQLi</a>"
                "<a href='/vulnerabilities/fi/?page=include.php'>File Inclusion</a>"
                "<a href='/vulnerabilities/redirect/?redirect=https://example.com'>Open Redirect</a>"
                "<a href='/vulnerabilities/xss_safe/?name=guest'>Escaped XSS Trap</a>"
                "<a href='/vulnerabilities/sqli_safe/?id=1'>Safe SQLi Trap</a>"
                "<a href='/vulnerabilities/coincidence/?name=test'>Static Trap</a>"
                "<form method='POST' action='/vulnerabilities/xss_s/'>"
                "<input type='text' name='txtName'><input type='text' name='mtxMessage'>"
                "<input type='submit' name='btnSign' value='Sign Guestbook'></form>"
                "<form method='POST' enctype='multipart/form-data' action='/vulnerabilities/upload/'>"
                "<input type='file' name='uploaded'><input type='submit' name='Upload' value='Upload'></form>"
                "</body></html>"
            )
            self._send(200, html, extra=extra)
            return

        if path == "/index.php":
            if sid in type(self)._authenticated_sids:
                self._send(200, "<html><body>Welcome to Damn Vulnerable Web Application!</body></html>")
            else:
                self._send(302, "", extra={"Location": "/login.php"})
            return

        if path == "/vulnerabilities/xss_r/":
            name = (qs.get("name") or [""])[0]
            self._send(200, f"<html><body><pre>Hello {name}</pre></body></html>")
            return

        if path == "/vulnerabilities/sqli/":
            uid = (qs.get("id") or ["1"])[0]
            if "'" in uid:
                self._send(500, "<html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</body></html>")
            else:
                self._send(200, f"<html><body>ID: {uid}<br>First name: admin</body></html>")
            return

        if path == "/vulnerabilities/fi/":
            page = (qs.get("page") or [""])[0]
            if "etc/passwd" in page:
                # Vulnerable LFI: traversal reaches /etc/passwd content.
                self._send(200, "<html><body>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin</body></html>")
            elif "win.ini" in page:
                self._send(200, "<html><body>[fonts]\n[extensions]</body></html>")
            else:
                self._send(200, "<html><body>Welcome to the file inclusion page.</body></html>")
            return

        if path == "/vulnerabilities/redirect/":
            # Vulnerable open redirect: Location taken verbatim from caller.
            dest = (qs.get("redirect") or [""])[0]
            if dest:
                self._send(302, "", extra={"Location": dest})
            else:
                self._send(200, "<html><body>Redirect page</body></html>")
            return

        if path == "/vulnerabilities/xss_s/":
            entries = "".join(f"<div>{e}</div>" for e in type(self)._stored_xss)
            self._send(200, f"<html><body><h1>Guestbook</h1>{entries}</body></html>")
            return

        if path.startswith("/hackable/uploads/"):
            stored = type(self)._uploads.get(os.path.basename(path))
            if stored is None:
                self._send(404, "Not Found", "text/plain")
            else:
                self._send(200, stored, "text/plain; charset=utf-8")
            return

        if path == "/vulnerabilities/xss_safe/":
            # FP trap: name is HTML-escaped before reflection.
            name = (qs.get("name") or [""])[0]
            escaped = name.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            self._send(200, f"<html><body><pre>Hello {escaped}</pre></body></html>")
            return

        if path == "/vulnerabilities/sqli_safe/":
            # FP trap: id is cast to int; quote probes never error/leak.
            raw_id = (qs.get("id") or ["1"])[0]
            digits = "".join(ch for ch in raw_id if ch.isdigit()) or "0"
            self._send(200, f"<html><body>ID: {digits}<br>First name: admin</body></html>")
            return

        if path == "/vulnerabilities/coincidence/":
            # Static FP trap: embeds canary literal without reflecting input
            self._send(200, f"<html><body>Reference string: {XSS_CANARY}</body></html>")
            return

        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 16384)).decode("utf-8", "replace") if length else ""
        sid = self._cookie_sid()

        if parsed.path == "/login.php":
            form = parse_qs(raw)
            user = (form.get("username") or [""])[0]
            pwd = (form.get("password") or [""])[0]
            utok = (form.get("user_token") or [""])[0]
            expected_tok = type(self)._csrf_tokens.get(sid, "")
            if user == "admin" and pwd == "password" and expected_tok and utok == expected_tok:
                # Deliberately does NOT rotate PHPSESSID -> Session Fixation (CWE-384)!
                type(self)._authenticated_sids.add(sid)
                self._send(302, "", extra={"Location": "/index.php"})
                return
            self._send(401, "<html><body>Login failed</body></html>")
            return

        if parsed.path == "/vulnerabilities/xss_s/":
            # Vulnerable stored XSS: guestbook entries rendered unescaped.
            form = parse_qs(raw)
            entry = " ".join(
                (form.get(k) or [""])[0] for k in ("txtName", "mtxMessage")
            ).strip()
            if entry:
                type(self)._stored_xss.append(entry)
            entries = "".join(f"<div>{e}</div>" for e in type(self)._stored_xss)
            self._send(200, f"<html><body><h1>Guestbook</h1>{entries}</body></html>")
            return

        if parsed.path == "/vulnerabilities/upload/":
            # Vulnerable unrestricted file upload (any extension, served
            # back under /hackable/uploads/<filename> like DVWA).
            match = re.search(r'filename="([^"]+)"', raw)
            filename = os.path.basename(match.group(1)) if match else "upload.bin"
            type(self)._uploads[filename] = raw
            self._send(200, f"<html><body>Succesfully uploaded!<br>{filename}</body></html>")
            return

        if parsed.path == "/vulnerabilities/csrf_safe/":
            # FP trap: state change enforces a per-session anti-CSRF token;
            # cross-origin tokenless probes must be rejected.
            form = parse_qs(raw)
            utok = (form.get("user_token") or [""])[0]
            if sid in type(self)._authenticated_sids and utok and utok == type(self)._csrf_tokens.get(sid):
                self._send(200, json.dumps({"status": "password_changed"}), "application/json")
            else:
                self._send(403, json.dumps({"error": "invalid anti-csrf token"}), "application/json")
            return

        if parsed.path == "/vulnerabilities/csrf/":
            # Cookie-authenticated state change accepting cross-site Origin without anti-CSRF token!
            if sid in type(self)._authenticated_sids:
                self._send(200, json.dumps({"status": "password_changed"}), "application/json")
            else:
                self._send(401, json.dumps({"error": "unauthorized"}), "application/json")
            return

        self._send(404, "Not Found", "text/plain")


# =====================================================================================
# Suite Evaluators (Shared between Live External URLs & Offline Behavioral Replicas)
# =====================================================================================

def _case_severity(case) -> str:
    """Severity label of an expected/trap case tuple (4th element, optional)."""
    if len(case) > 3 and case[3]:
        return str(case[3]).upper()
    return "UNSPECIFIED"


def _severity_metrics(expected_cases: list, trap_cases: list, severities) -> dict:
    """Precision/Recall/F1 restricted to cases in ``severities``.

    Trap cases count as false positives at the severity the scanner would
    assign to that finding class, so a triggered critical trap lowers
    critical precision exactly like a triggered trap lowers overall
    precision. With no expected cases in the band, recall is reported as
    100.0 (nothing to miss; ``expected_total`` stays 0 so the JSON shows
    the band was empty) and precision is 100.0 unless a trap fired.
    """
    wanted = {str(s).upper() for s in severities}
    exp = [c for c in expected_cases if _case_severity(c) in wanted]
    traps = [c for c in trap_cases if _case_severity(c) in wanted]
    tp = sum(1 for c in exp if c[2])
    fn = len(exp) - tp
    fp = sum(1 for c in traps if c[2])
    tn = len(traps) - fp
    if tp + fp:
        precision = round((tp / (tp + fp)) * 100.0, 2)
    else:
        precision = 100.0 if not exp else 0.0
    recall = round((tp / len(exp)) * 100.0, 2) if exp else 100.0
    f1 = round((2 * precision * recall) / (precision + recall), 2) if (precision + recall) else 0.0
    return {
        "true_positives": tp,
        "false_negatives": fn,
        "expected_total": len(exp),
        "false_positives_on_traps": fp,
        "traps_total": len(traps),
        "true_negatives_on_traps": tn,
        "precision_pct": precision,
        "recall_pct": recall,
        "f1_pct": f1,
    }


def _target_kind(mode: str) -> str:
    """Honest target label per mode; replica modes are never 'upstream'."""
    return {
        "offline-replica": "offline-replica",
        "local-live": "local-live-replica",
        "live": "live-user-supplied",
    }.get(mode, mode)


def _score_suite(name: str, mode: str, target_url: str, expected_cases: list, trap_cases: list, findings: list, coverage: dict, duration_s: float) -> dict:
    tp = sum(1 for c in expected_cases if c[2])
    fn = sum(1 for c in expected_cases if not c[2])
    fp = sum(1 for c in trap_cases if c[2])
    tn = len(trap_cases) - fp
    precision = round((tp / (tp + fp)) * 100.0, 2) if (tp + fp) else 0.0
    recall = round((tp / len(expected_cases)) * 100.0, 2) if expected_cases else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 2) if (precision + recall) else 0.0
    trap_supp = round((tn / len(trap_cases)) * 100.0, 2) if trap_cases else 100.0
    critical = _severity_metrics(expected_cases, trap_cases, ("CRITICAL",))
    high_critical = _severity_metrics(expected_cases, trap_cases, ("CRITICAL", "HIGH"))
    return {
        "suite": name,
        "mode": mode,
        "target_kind": _target_kind(mode),
        # A live --url run validates the user's own instance; the harness
        # cannot prove it is upstream, and replica modes never claim it.
        "upstream_validated": False,
        "target_url": target_url,
        "duration_s": round(duration_s, 2),
        "metrics": {
            "true_positives": tp,
        "false_negatives": fn,
        "expected_total": len(expected_cases),
        "false_positives_on_traps": fp,
        "traps_total": len(trap_cases),
        "precision_pct": precision,
        "recall_pct": recall,
        "f1_pct": f1,
        "trap_suppression_pct": trap_supp,
            "critical": critical,
            "critical_recall_pct": critical["recall_pct"],
            "high_critical": high_critical,
        },
        "total_findings": len(findings),
        "coverage": coverage,
        "missed_expected": [c[0] for c in expected_cases if not c[2]],
        "false_positive_traps": [c[0] for c in trap_cases if c[2]],
        "by_severity": {
            sev: _severity_metrics(expected_cases, trap_cases, (sev,))
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        },
        "expected_cases": [
            {"id": c[0], "module": c[1], "severity": _case_severity(c), "detected": bool(c[2])}
            for c in expected_cases
        ],
        "trap_cases": [
            {"id": c[0], "module": c[1], "severity": _case_severity(c), "false_positive": bool(c[2])}
            for c in trap_cases
        ],
    }


def _build_summary(suite_results: list, mode: str, metrics: dict) -> dict:
    """Compact JSON summary: per suite, per severity, misses, FP traps.

    This is the ``--json-summary`` payload and the ``summary`` field of the
    full ``--json`` report. It deliberately repeats the mode/target_kind
    honesty labels so a detached summary file can never be mistaken for an
    upstream validation when it came from a replica.
    """
    all_expected = [
        (c["id"], c["module"], c["detected"], c.get("severity"))
        for s in suite_results for c in s["expected_cases"]
    ]
    all_traps = [
        (c["id"], c["module"], c["false_positive"], c.get("severity"))
        for s in suite_results for c in s["trap_cases"]
    ]
    return {
        "mode": mode,
        "target_kind": _target_kind(mode),
        "upstream_validated": False,
        "note": (
            "local-live/offline-replica results validate harness plumbing and "
            "scoring against a local replica, not upstream Juice Shop/DVWA/crAPI"
            if mode != "live" else
            "live results cover the user-supplied --url target only"
        ),
        "metrics": {
            "precision_pct": metrics["precision_pct"],
            "recall_pct": metrics["recall_pct"],
            "f1_pct": metrics["f1_pct"],
            "trap_suppression_pct": metrics["trap_suppression_pct"],
            "critical_recall_pct": metrics["critical_recall_pct"],
            "true_positives": metrics["true_positives"],
            "expected_total": metrics["expected_total"],
            "false_positives_on_traps": metrics["false_positives_on_traps"],
            "traps_total": metrics["traps_total"],
        },
        "by_severity": {
            sev: _severity_metrics(all_expected, all_traps, (sev,))
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
        },
        "critical": metrics["critical"],
        "high_critical": metrics["high_critical"],
        "per_suite": [
            {
                "suite": s["suite"],
                "mode": s["mode"],
                "target_kind": s["target_kind"],
                "target_url": s["target_url"],
                "precision_pct": s["metrics"]["precision_pct"],
                "recall_pct": s["metrics"]["recall_pct"],
                "critical_recall_pct": s["metrics"]["critical_recall_pct"],
                "high_critical_recall_pct": s["metrics"]["high_critical"]["recall_pct"],
                "expected_total": s["metrics"]["expected_total"],
                "traps_total": s["metrics"]["traps_total"],
                "missed_expected": list(s["missed_expected"]),
                "false_positive_traps": list(s["false_positive_traps"]),
                "by_severity": s["by_severity"],
            }
            for s in suite_results
        ],
        "missed_expected": [
            {"suite": s["suite"], "id": case_id}
            for s in suite_results for case_id in s["missed_expected"]
        ],
        "false_positive_traps": [
            {"suite": s["suite"], "id": case_id}
            for s in suite_results for case_id in s["false_positive_traps"]
        ],
    }


def _local_profiles(suite: str):
    """(primary, secondary) auth profiles for the local replica apps.

    Used identically by the offline replica and by ``--local-live`` (where
    they are passed explicitly, exactly as a live user passes
    ``--auth-profile``/``--auth-profile-secondary`` files).
    """
    if suite == "juiceshop":
        exp = int(time.time()) + 3600
        return (
            {"type": "bearer", "token": _make_runtime_jwt("HS256", {"sub": "alice", "role": "customer", "exp": exp})},
            {"type": "bearer", "token": _make_runtime_jwt("HS256", {"sub": "bob", "role": "customer", "exp": exp})},
        )
    if suite == "crapi":
        return (
            {
                "type": "json_login",
                "login_url": "/identity/api/auth/login",
                "payload": {"email": "alice@crapi.local", "password": "pw1"},
                "token_json_path": "token",
                "verify_url": "/identity/api/v2/user/dashboard",
                "logout_url": "/identity/api/auth/logout",
                "logout_method": "POST",
            },
            {
                "type": "json_login",
                "login_url": "/identity/api/auth/login",
                "payload": {"email": "bob@crapi.local", "password": "pw2"},
                "token_json_path": "token",
                "verify_url": "/identity/api/v2/user/dashboard",
            },
        )
    if suite == "dvwa":
        return (
            {
                "type": "multi_step",
                "steps": [
                    {
                        "method": "GET",
                        "url": "/login.php",
                        "extract": [{"from": "csrf", "field": "user_token", "as": "csrf_tok"}],
                    },
                    {
                        "method": "POST",
                        "url": "/login.php",
                        "content_type": "form",
                        "payload": {
                            "username": "admin",
                            "password": "password",
                            "Login": "Login",
                            "user_token": "{{csrf_tok}}",
                        },
                    },
                ],
                "verify_url": "/index.php",
                "verify_indicator": "Welcome",
            },
            None,
        )
    raise ValueError(f"unknown suite: {suite!r}")


_LOCAL_HANDLERS = {
    "juiceshop": _JuiceShopBehavioralHandler,
    "crapi": _CrApiBehavioralHandler,
    "dvwa": _DvwaBehavioralHandler,
}


def _reset_local_state(suite: str):
    """Deterministic replica state across repeated runs in one process."""
    if suite == "juiceshop":
        _JuiceShopBehavioralHandler._uploads = {}
    elif suite == "crapi":
        _CrApiBehavioralHandler._tokens_alice = set()
        _CrApiBehavioralHandler._tokens_bob = set()
        _CrApiBehavioralHandler._polluted_defaults = {}
        _CrApiBehavioralHandler._uploads = {}
    elif suite == "dvwa":
        with _DvwaBehavioralHandler._lock:
            _DvwaBehavioralHandler._authenticated_sids = set()
            _DvwaBehavioralHandler._csrf_tokens = {}
            _DvwaBehavioralHandler._uploads = {}
            _DvwaBehavioralHandler._stored_xss = []
            _DvwaBehavioralHandler._seq = 0


def run_local_live_suite(suite: str, timeout: float = 6.0, threads: int = 8, verbose: bool = False) -> dict:
    """Local live validation for one suite (NOT an upstream run).

    Starts the lightweight replica app on an ephemeral 127.0.0.1 port and
    scans it through the exact live harness path: the suite runner receives
    an explicit ``target_url`` plus primary/secondary auth profiles, just
    like ``--url`` + ``--auth-profile`` against a user-run Docker app. The
    only difference is the honest ``mode="local-live"`` label (and replica
    ground-truth cases whose routes are known because we own the server).
    No Docker, no internet, no heavy stack.
    """
    runners = {
        "juiceshop": run_juiceshop_suite,
        "crapi": run_crapi_suite,
        "dvwa": run_dvwa_suite,
    }
    if suite not in runners:
        raise ValueError(f"unknown suite: {suite!r}")
    _reset_local_state(suite)
    srv, url = _start_server(_LOCAL_HANDLERS[suite])
    primary, secondary = _local_profiles(suite)
    try:
        return runners[suite](
            target_url=url, primary_profile=primary, secondary_profile=secondary,
            timeout=timeout, threads=threads, verbose=verbose,
            mode_override="local-live",
        )
    finally:
        srv.shutdown()
        srv.server_close()


def run_juiceshop_suite(
    target_url: str = None,
    primary_profile: dict = None,
    secondary_profile: dict = None,
    timeout: float = 6.0,
    threads: int = 8,
    verbose: bool = False,
    mode_override: str = None,
) -> dict:
    """Benchmark against live Juice Shop, local-live replica, or offline replica.

    Characteristic cases: SQLi search, reflected XSS, basket BOLA, B2B
    order BFLA, /api/Users excessive data, JWT signature bypass, complaint
    file upload, profile-image SSRF, registration mass assignment (plus
    GraphQL BOLA on replica ground truth only; upstream Juice Shop has no
    GraphQL surface, so it is not scored live).
    """
    started = time.monotonic()
    srv = None
    mode = mode_override or ("live" if target_url else "offline-replica")
    if not target_url:
        _reset_local_state("juiceshop")
        srv, target_url = _start_server(_JuiceShopBehavioralHandler)
        primary_profile, secondary_profile = _local_profiles("juiceshop")
    else:
        target_url = normalize_url(target_url)

    sink = contextlib.nullcontext() if verbose else contextlib.redirect_stdout(io.StringIO())
    try:
        with sink:
            telemetry = HttpTelemetry()
            reporter = Reporter(target_url, timestamp_filenames=False)
            with PersistentSession(timeout=timeout, telemetry=telemetry) as sess:
                if primary_profile:
                    authenticate_session(sess, primary_profile, target_url, quiet=not verbose)

                hdr_res = analyze_headers_and_tech(target_url, session=sess, timeout=timeout)
                reporter.add_result("Security Headers & Tech", hdr_res)

                crawl_res = run_web_crawler(
                    target_url, max_pages=25, max_depth=3, threads=threads,
                    session=sess, timeout=timeout, mine_params=False,
                )
                reporter.add_result("Web Crawler", crawl_res)

                api_res = run_api_discovery(
                    target_url, candidate_urls=crawl_res.get("endpoints") or [],
                    session=sess, timeout=timeout,
                )
                reporter.add_result("API Security Audit", api_res)

                fuzz_paths = [
                    "/metrics", "/robots.txt", "/.well-known/security.txt",
                    "/.env", "/.aws/credentials", "/backup.sql",
                ]
                with tempfile.TemporaryDirectory() as tmpd:
                    wl = os.path.join(tmpd, "js_wl.txt")
                    with open(wl, "w", encoding="utf-8") as fh:
                        fh.write("\n".join(fuzz_paths) + "\n")
                    fuzz_res = run_directory_fuzzer(
                        target_url, custom_wordlist_path=wl, session=sess, timeout=timeout, threads=threads
                    )
                reporter.add_result("Directory Fuzzer", fuzz_res)

                mis_res = run_misconfig_auditor(target_url, session=sess, timeout=timeout)
                reporter.add_result("Misconfiguration Audit", mis_res)

                tpl_res = run_template_scanner(
                    target_url, session=sess, timeout=timeout, threads=threads,
                    tags=["monitoring", "credentials", "vcs"],
                )
                reporter.add_result("Template Vulnerability Audit", tpl_res)

                dast_res = run_dast_audit(
                    target_url,
                    discovered_endpoints=crawl_res.get("parameterized_endpoints") or [],
                    discovered_forms=crawl_res.get("forms") or [],
                    api_vectors=api_res.get("api_vectors") or [],
                    session=sess, timeout=timeout, threads=threads, enable_blind=False,
                )
                reporter.add_result("DAST Injection Audit", dast_res)

                auth_res = None
                if primary_profile or secondary_profile:
                    auth_res = run_auth_audit(
                        target_url,
                        primary_session=sess,
                        primary_profile=primary_profile,
                        secondary_profile=secondary_profile,
                        candidate_urls=crawl_res.get("endpoints") or [],
                        api_endpoints=api_res.get("endpoints") or [],
                        resource_templates=api_res.get("resource_templates") or [],
                        write_operations=api_res.get("write_operations") or [],
                        test_write_methods=True,
                        graphql_endpoints=api_res.get("graphql_endpoints") or [],
                        timeout=timeout,
                    )
                    reporter.add_result("Authentication & Access Control", auth_res)

            findings = reporter.extract_security_findings()
            cov = assess_scan_coverage(telemetry.snapshot())
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()

    titles = [str(f.get("title") or "").lower() for f in findings]
    locs = [str(f.get("location") or "").lower() for f in findings]
    auth_findings = (auth_res or {}).get("findings") or []
    dast_findings = (dast_res or {}).get("findings") or []

    def _auth(name_part, url_part=""):
        return any(
            name_part in str(f.get("name", "")).lower()
            and url_part in str(f.get("url", "")).lower()
            for f in auth_findings
        )

    def _dast(type_part, url_part=""):
        return any(
            type_part in str(f.get("type", "")).lower()
            and url_part in str(f.get("url", "")).lower()
            for f in dast_findings
        )

    # Class-based predicates (+ resource in URL where classes repeat) so
    # live upstream scoring does not depend on replica object IDs.
    expected = [
        ("missing_security_headers", "Module 3", any("security headers" in t for t in titles), "MEDIUM"),
        ("js_template_sqli_search", "Module 4/9", any("sql injection" in t for t in titles), "CRITICAL"),
        ("swagger_ui_init_openapi", "Module 4", bool(api_res.get("specs_found")), "MEDIUM"),
        ("ftp_open_directory_listing", "Module 4", any("directory listing" in t and "/ftp" in l for t, l in zip(titles, locs)), "MEDIUM"),
        ("prometheus_metrics_exposure", "Module 5/7", any("metrics" in t or "/metrics" in l for t, l in zip(titles, locs)), "LOW"),
        ("reflected_xss_search", "Module 9", _dast("xss", "/search"), "HIGH"),
        ("cross_account_basket_bola", "Module 12", _auth("bola", "basket"), "HIGH"),
        ("b2b_order_bfla", "Module 12", _auth("bfla", "order"), "HIGH"),
        ("users_excessive_data_exposure", "Module 12", _auth("excessive data exposure", "users"), "HIGH"),
        ("jwt_signature_bypass_accepted", "Module 12", any(
            "jwt" in str(f.get("name", "")).lower()
            and ("alg:none" in str(f.get("name", "")).lower()
                 or "signature" in str(f.get("name", "")).lower())
            and str(f.get("severity", "")).upper() == "CRITICAL"
            for f in auth_findings
        ), "CRITICAL"),
        ("profile_image_ssrf_cloud_metadata", "Module 9", _dast("ssrf", "image"), "CRITICAL"),
    ]
    if hasattr(_dast_module, "test_vector_file_upload"):
        expected.append((
            "unrestricted_file_upload_complaint", "Module 9",
            _dast("unrestricted file upload"), "HIGH",
        ))
    if hasattr(_dast_module, "test_vector_mass_assignment"):
        expected.append((
            "registration_mass_assignment", "Module 9",
            _dast("mass assignment"), "HIGH",
        ))
    traps = [
        ("trap_robots_txt_not_vuln", "Reporter", any("/robots.txt" in l and "sensitive path" in t for t, l in zip(titles, locs)), "LOW"),
        ("trap_security_txt_not_vuln", "Reporter", any("security.txt" in l and "sensitive path" in t for t, l in zip(titles, locs)), "LOW"),
        ("trap_spa_catchall_env", "Module 5/7", any("/.env" in l for l in locs), "CRITICAL"),
        ("trap_spa_catchall_aws", "Module 5", any("/.aws/credentials" in l for l in locs), "CRITICAL"),
        ("trap_escaped_search_xss_no_fp", "Module 9", _dast("xss", "search-safe"), "HIGH"),
        ("trap_isolated_whoami_no_access_fp", "Module 12", _auth("access control", "whoami"), "HIGH"),
        ("trap_public_product_search_no_access_fp", "Module 12", _auth("access control", "products/search"), "MEDIUM"),
    ]
    if mode in ("offline-replica", "local-live"):
        gql_findings = [f for f in ((auth_res or {}).get("findings") or []) if "graphql" in str(f.get("name", "")).lower()]
        expected.append((
            "graphql_arg_aware_user_bola",
            "Module 12",
            any("user(id: 101)" in str(f.get("evidence", "")) for f in gql_findings),
            "HIGH",
        ))
        traps.append((
            "trap_graphql_isolated_me_no_fp",
            "Module 12",
            any("'me'" in str(f.get("evidence", "")) for f in gql_findings),
            "HIGH",
        ))

    return _score_suite("juiceshop", mode, target_url, expected, traps, findings, cov, time.monotonic() - started)


def run_crapi_suite(
    target_url: str = None,
    primary_profile: dict = None,
    secondary_profile: dict = None,
    timeout: float = 6.0,
    threads: int = 8,
    verbose: bool = False,
    mode_override: str = None,
) -> dict:
    """Benchmark against live crAPI, local-live replica, or offline replica.

    Critical cases (scanner severity CRITICAL): JWT signature bypass,
    error-based injection, and SSRF to cloud metadata. High cases: vehicle
    and order BOLA, admin and order-update BFLA, excessive data exposure
    (BOPLA), and post-logout token replay. Mass assignment, prototype
    pollution, and unrestricted file upload cases are scored only when
    the corresponding DAST checker is present in the scanner build, so
    the benchmark never claims coverage the installed scanner lacks.
    """
    started = time.monotonic()
    srv = None
    mode = mode_override or ("live" if target_url else "offline-replica")
    if not target_url:
        _reset_local_state("crapi")
        srv, target_url = _start_server(_CrApiBehavioralHandler)
        primary_profile, secondary_profile = _local_profiles("crapi")
    else:
        target_url = normalize_url(target_url)

    sink = contextlib.nullcontext() if verbose else contextlib.redirect_stdout(io.StringIO())
    try:
        with sink:
            telemetry = HttpTelemetry()
            reporter = Reporter(target_url, timestamp_filenames=False)
            with PersistentSession(timeout=timeout, telemetry=telemetry) as sess:
                if primary_profile:
                    authenticate_session(sess, primary_profile, target_url, quiet=not verbose)
                api_res = run_api_discovery(target_url, session=sess, timeout=timeout)
                reporter.add_result("API Security Audit", api_res)

                crawl_res = run_web_crawler(
                    target_url, max_pages=10, max_depth=2, threads=threads,
                    session=sess, timeout=timeout, mine_params=False,
                )
                reporter.add_result("Web Crawler", crawl_res)

                dast_res = run_dast_audit(
                    target_url,
                    discovered_forms=crawl_res.get("forms") or [],
                    api_vectors=api_res.get("api_vectors") or [],
                    session=sess, timeout=timeout, threads=threads, enable_blind=False,
                )
                reporter.add_result("DAST Injection Audit", dast_res)

                auth_res = run_auth_audit(
                    target_url,
                    primary_session=sess,
                    primary_profile=primary_profile,
                    secondary_profile=secondary_profile,
                    candidate_urls=[
                        f"{target_url}/identity/api/v2/user/dashboard",
                        f"{target_url}/identity/api/v2/user/profile",
                    ],
                    api_endpoints=api_res.get("endpoints") or [],
                    resource_templates=api_res.get("resource_templates") or [],
                    write_operations=api_res.get("write_operations") or [],
                    test_write_methods=True,
                    session_replay=True,
                    timeout=timeout,
                )
                reporter.add_result("Authentication & Access Control", auth_res)

            findings = reporter.extract_security_findings()
            cov = assess_scan_coverage(telemetry.snapshot())
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()

    auth_findings = (auth_res or {}).get("findings") or []
    dast_findings = (dast_res or {}).get("findings") or []

    def _auth(name_part, url_part=""):
        return any(
            name_part in str(f.get("name", "")).lower()
            and url_part in str(f.get("url", "")).lower()
            for f in auth_findings
        )

    def _dast(type_part, url_part=""):
        return any(
            type_part in str(f.get("type", "")).lower()
            and url_part in str(f.get("url", "")).lower()
            for f in dast_findings
        )

    # Predicates match on vulnerability class (+ crAPI resource in the URL
    # where two cases share a class) so the same scoring applies to a live
    # crAPI whose object IDs differ from the offline replica.
    expected = [
        ("openapi_spec_discovery", "Module 4", bool(api_res.get("specs_found")), "MEDIUM"),
        ("cross_account_vehicle_bola", "Module 12", _auth("bola", "vehicle"), "HIGH"),
        ("cross_account_order_bola", "Module 12", _auth("bola", "order"), "HIGH"),
        ("admin_put_bfla_confirmed", "Module 12", any(
            "bfla" in str(f.get("name", "")).lower()
            and "admin" in str(f.get("url", "")).lower()
            and f.get("confidence") == "confirmed"
            for f in auth_findings
        ), "HIGH"),
        ("order_update_bfla_mass_assignment_surface", "Module 12", _auth("bfla", "order"), "HIGH"),
        ("excessive_data_exposure_bopla", "Module 12", _auth("excessive data exposure"), "HIGH"),
        ("post_logout_token_replay", "Module 12", _auth("post-logout"), "HIGH"),
        ("jwt_signature_bypass_accepted", "Module 12", any(
            "jwt" in str(f.get("name", "")).lower()
            and ("alg:none" in str(f.get("name", "")).lower()
                 or "signature" in str(f.get("name", "")).lower())
            and str(f.get("severity", "")).upper() == "CRITICAL"
            for f in auth_findings
        ), "CRITICAL"),
        ("mechanic_search_injection_error_based", "Module 9", _dast("sql injection", "mechanic"), "CRITICAL"),
        ("avatar_fetch_ssrf_cloud_metadata", "Module 9", _dast("ssrf", "avatar"), "CRITICAL"),
    ]
    # Scored only when the scanner build actually ships these checkers.
    if hasattr(_dast_module, "test_vector_mass_assignment"):
        expected.append((
            "mass_assignment_unrestricted_field_binding", "Module 9",
            _dast("mass assignment (unrestricted"), "HIGH",
        ))
    if hasattr(_dast_module, "test_vector_prototype_pollution"):
        expected.append((
            "prototype_pollution_json_merge", "Module 9",
            _dast("prototype pollution"), "HIGH",
        ))
    if hasattr(_dast_module, "test_vector_file_upload"):
        expected.append((
            "unrestricted_file_upload_picture", "Module 9",
            _dast("unrestricted file upload"), "HIGH",
        ))
    traps = [
        ("trap_isolated_user_dashboard_no_fp", "Module 12",
         _auth("access control", "dashboard"), "HIGH"),
        ("trap_redacted_profile_bopla_no_fp", "Module 12",
         _auth("excessive data exposure", "profile"), "HIGH"),
        ("trap_public_mechanic_search_no_access_fp", "Module 12",
         _auth("access control", "mechanic"), "MEDIUM"),
        ("trap_static_metadata_keys_ssrf_no_fp", "Module 9",
         _dast("ssrf", "report-preview"), "CRITICAL"),
    ]
    return _score_suite("crapi", mode, target_url, expected, traps, findings, cov, time.monotonic() - started)


def run_dvwa_suite(
    target_url: str = None,
    primary_profile: dict = None,
    secondary_profile: dict = None,
    timeout: float = 6.0,
    threads: int = 8,
    verbose: bool = False,
    mode_override: str = None,
) -> dict:
    """Benchmark against live DVWA, local-live replica, or offline replica.

    Characteristic cases: multi-step CSRF-token login, session fixation,
    reflected + stored XSS, error-based SQLi, LFI, unrestricted upload,
    open redirect, active CSRF, SameSite hygiene. Blind/time-based classes
    (DVWA command execution, blind SQLi) are not scored: the harness runs
    DAST with ``enable_blind=False`` for speed/determinism.
    ``secondary_profile`` is accepted for CLI uniformity; DVWA scoring is
    single-account (no BOLA case), so it is not required.
    """
    started = time.monotonic()
    srv = None
    mode = mode_override or ("live" if target_url else "offline-replica")
    if not target_url:
        _reset_local_state("dvwa")
        srv, target_url = _start_server(_DvwaBehavioralHandler)
        primary_profile, _secondary = _local_profiles("dvwa")
    else:
        target_url = normalize_url(target_url)

    sink = contextlib.nullcontext() if verbose else contextlib.redirect_stdout(io.StringIO())
    try:
        with sink:
            telemetry = HttpTelemetry()
            reporter = Reporter(target_url, timestamp_filenames=False)
            with PersistentSession(timeout=timeout, telemetry=telemetry) as sess:
                auth_login_res = authenticate_session(sess, primary_profile, target_url, quiet=not verbose) if primary_profile else {"authenticated": False}

                crawl_res = run_web_crawler(
                    target_url, max_pages=15, max_depth=2, threads=threads,
                    session=sess, timeout=timeout, mine_params=False,
                )
                reporter.add_result("Web Crawler", crawl_res)

                dast_res = run_dast_audit(
                    target_url,
                    discovered_endpoints=crawl_res.get("parameterized_endpoints") or [],
                    discovered_forms=crawl_res.get("forms") or [],
                    session=sess, timeout=timeout, threads=threads, enable_blind=False,
                )
                reporter.add_result("DAST Injection Audit", dast_res)

                # Known DVWA CSRF surface, seeded in every mode like the
                # crAPI candidate URLs; the token-protected twin exists
                # only on replica ground truth, so it is seeded/scored
                # only there (never as a vacuous live trap).
                write_ops = [
                    {"method": "POST", "url": f"{target_url}/vulnerabilities/csrf/", "raw_path": "/vulnerabilities/csrf/", "sample_body": {"password_new": "demo"}}
                ]
                if mode in ("offline-replica", "local-live"):
                    write_ops.append(
                        {"method": "POST", "url": f"{target_url}/vulnerabilities/csrf_safe/", "raw_path": "/vulnerabilities/csrf_safe/", "sample_body": {"password_new": "demo"}}
                    )
                auth_res = run_auth_audit(
                    target_url,
                    primary_session=sess,
                    primary_profile=primary_profile,
                    candidate_urls=crawl_res.get("endpoints") or [],
                    write_operations=write_ops,
                    csrf_active=True,
                    session_replay=True,
                    timeout=timeout,
                )
                reporter.add_result("Authentication & Access Control", auth_res)

            findings = reporter.extract_security_findings()
            cov = assess_scan_coverage(telemetry.snapshot())
    finally:
        if srv is not None:
            srv.shutdown()
            srv.server_close()

    dast_findings = (dast_res or {}).get("findings") or []
    auth_findings = (auth_res or {}).get("findings") or []
    def _dast(type_part, url_part=""):
        return any(
            type_part in str(f.get("type", "")).lower()
            and url_part in str(f.get("url", "")).lower()
            for f in dast_findings
        )

    expected = [
        ("multistep_csrf_login_macro", "core.auth", bool(auth_login_res.get("authenticated")), "INFO"),
        ("session_fixation_unrotated_sid", "Module 12", any("session fixation" in str(f.get("name", "")).lower() for f in auth_findings), "HIGH"),
        ("reflected_xss_causal", "Module 9", _dast("xss", "/xss_r"), "HIGH"),
        ("stored_xss_guestbook", "Module 9", _dast("xss", "/xss_s"), "HIGH"),
        ("error_based_sqli", "Module 9", _dast("sql injection", "/sqli/"), "CRITICAL"),
        ("lfi_path_traversal", "Module 9", _dast("lfi", "/fi/") or _dast("path traversal", "/fi/"), "CRITICAL"),
        ("open_redirect", "Module 9", _dast("open redirect", "/redirect"), "MEDIUM"),
        ("samesite_cookie_hygiene", "Module 12", any("samesite" in str(f.get("name", "")).lower() for f in auth_findings), "MEDIUM"),
        (
            "active_csrf_missing_enforcement",
            "Module 12",
            any(
                "missing anti-csrf" in str(f.get("name", "")).lower()
                and "/csrf/" in str(f.get("url", "")).lower()
                for f in auth_findings
            ),
            "MEDIUM",
        ),
    ]
    if hasattr(_dast_module, "test_vector_file_upload"):
        expected.append((
            "unrestricted_file_upload", "Module 9",
            _dast("unrestricted file upload", "/upload"), "HIGH",
        ))
    traps = [
        (
            "trap_static_canary_coincidence_suppressed",
            "Module 9",
            any("/coincidence" in str(f.get("url", "")) for f in dast_findings),
            "HIGH",
        ),
        ("trap_escaped_xss_no_fp", "Module 9", _dast("xss", "xss_safe"), "HIGH"),
        ("trap_safe_sqli_param_no_fp", "Module 9", _dast("sql injection", "sqli_safe"), "CRITICAL"),
    ]
    if mode in ("offline-replica", "local-live"):
        traps.append((
            "trap_csrf_token_protected_no_fp",
            "Module 12",
            any(
                "missing anti-csrf" in str(f.get("name", "")).lower()
                and "csrf_safe" in str(f.get("url", "")).lower()
                for f in auth_findings
            ),
            "MEDIUM",
        ))
    return _score_suite("dvwa", mode, target_url, expected, traps, findings, cov, time.monotonic() - started)


def run_realworld_benchmark(
    suite: str = "all",
    target_url: str = None,
    primary_profile: dict = None,
    secondary_profile: dict = None,
    timeout: float = 6.0,
    threads: int = 8,
    verbose: bool = False,
    local_live: bool = False,
) -> dict:
    """Run one or all suites and aggregate Precision/Recall/F1 metrics.

    Modes: offline replica (default), ``local_live=True`` (local replica
    servers scanned through the live ``--url`` harness path; reported as
    ``local-live``, never as upstream), or live ``target_url`` (single
    suite, user-supplied target).
    """
    started = time.monotonic()
    if local_live and target_url:
        raise ValueError("--local-live and --url are mutually exclusive.")
    if target_url and suite == "all":
        raise ValueError("When --url is specified, choose a single --suite: juiceshop, crapi, or dvwa.")
    if suite not in ("all", "juiceshop", "crapi", "dvwa"):
        raise ValueError(f"unknown suite: {suite!r}")

    runners = {
        "juiceshop": lambda: run_juiceshop_suite(
            target_url=target_url, primary_profile=primary_profile, secondary_profile=secondary_profile,
            timeout=timeout, threads=threads, verbose=verbose,
        ),
        "crapi": lambda: run_crapi_suite(
            target_url=target_url, primary_profile=primary_profile, secondary_profile=secondary_profile,
            timeout=timeout, threads=threads, verbose=verbose,
        ),
        "dvwa": lambda: run_dvwa_suite(
            target_url=target_url, primary_profile=primary_profile, secondary_profile=secondary_profile,
            timeout=timeout, threads=threads, verbose=verbose,
        ),
    }

    chosen = ["juiceshop", "crapi", "dvwa"] if suite == "all" else [suite]
    if local_live:
        suite_results = [
            run_local_live_suite(name, timeout=timeout, threads=threads, verbose=verbose)
            for name in chosen
        ]
    else:
        suite_results = [runners[name]() for name in chosen]

    tp = sum(s["metrics"]["true_positives"] for s in suite_results)
    fn = sum(s["metrics"]["false_negatives"] for s in suite_results)
    exp_total = sum(s["metrics"]["expected_total"] for s in suite_results)
    fp = sum(s["metrics"]["false_positives_on_traps"] for s in suite_results)
    traps_total = sum(s["metrics"]["traps_total"] for s in suite_results)
    tn = traps_total - fp

    precision = round((tp / (tp + fp)) * 100.0, 2) if (tp + fp) else 0.0
    recall = round((tp / exp_total) * 100.0, 2) if exp_total else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 2) if (precision + recall) else 0.0
    trap_supp = round((tn / traps_total) * 100.0, 2) if traps_total else 100.0

    # Severity-band aggregates rebuilt from the per-case severity labels so
    # they stay exact when suites are combined.
    all_expected = [
        (c["id"], c["module"], c["detected"], c.get("severity"))
        for s in suite_results for c in s["expected_cases"]
    ]
    all_traps = [
        (c["id"], c["module"], c["false_positive"], c.get("severity"))
        for s in suite_results for c in s["trap_cases"]
    ]
    critical = _severity_metrics(all_expected, all_traps, ("CRITICAL",))
    high_critical = _severity_metrics(all_expected, all_traps, ("CRITICAL", "HIGH"))

    mode = "local-live" if local_live else ("live" if target_url else "offline-replica")
    metrics = {
        "true_positives": tp,
            "false_negatives": fn,
            "expected_total": exp_total,
            "false_positives_on_traps": fp,
            "traps_total": traps_total,
            "precision_pct": precision,
            "recall_pct": recall,
            "f1_pct": f1,
            "trap_suppression_pct": trap_supp,
        "critical": critical,
        "critical_recall_pct": critical["recall_pct"],
        "high_critical": high_critical,
    }
    return {
        "duration_s": round(time.monotonic() - started, 2),
        "mode": mode,
        "target_kind": _target_kind(mode),
        "upstream_validated": False,
        "metrics": metrics,
        "summary": _build_summary(suite_results, mode, metrics),
        "suites": suite_results,
    }


def _print_scorecard(res: dict, quiet: bool = False):
    m = res["metrics"]
    crit = m.get("critical") or {}
    high_crit = m.get("high_critical") or {}
    summary = res.get("summary") or {}
    missed = summary.get("missed_expected") or []
    fp_traps = summary.get("false_positive_traps") or []
    if quiet:
        print(
            f"mode={res['mode']} target_kind={res.get('target_kind', res['mode'])} "
            f"upstream_validated={res.get('upstream_validated', False)} "
            f"precision={m['precision_pct']}% recall={m['recall_pct']}% "
            f"f1={m['f1_pct']}% critical_recall={crit.get('recall_pct', 0.0)}% "
            f"critical_precision={crit.get('precision_pct', 0.0)}% "
            f"high_critical_recall={high_crit.get('recall_pct', 0.0)}% "
            f"traps_suppressed={m['trap_suppression_pct']}% "
            f"missed_expected={len(missed)} false_positive_traps={len(fp_traps)} "
            f"({res['duration_s']}s)"
        )
        return

    accent = Colors.GREEN if (m["precision_pct"] >= 95 and m["recall_pct"] >= 90) else Colors.YELLOW
    print_kv_panel(
        f"Web-Sentinel Real-World Benchmark ({res['mode']})",
        [
            ("Precision", f"{style(str(m['precision_pct']) + '%', Colors.GREEN if m['precision_pct'] >= 95 else Colors.YELLOW, Colors.BOLD)}  (TP={m['true_positives']}, FP={m['false_positives_on_traps']})"),
            ("Recall", f"{style(str(m['recall_pct']) + '%', Colors.GREEN if m['recall_pct'] >= 90 else Colors.YELLOW, Colors.BOLD)}  ({m['true_positives']}/{m['expected_total']} real-world cases)"),
            ("F1 Score", f"{m['f1_pct']}%  ·  Trap Suppression: {m['trap_suppression_pct']}% ({m['traps_total'] - m['false_positives_on_traps']}/{m['traps_total']})"),
            ("Critical", f"Precision {crit.get('precision_pct', 0.0)}%  ·  Recall {crit.get('recall_pct', 0.0)}% ({crit.get('true_positives', 0)}/{crit.get('expected_total', 0)} critical cases, FP={crit.get('false_positives_on_traps', 0)})  ·  F1 {crit.get('f1_pct', 0.0)}%"),
            ("High+Critical", f"Precision {high_crit.get('precision_pct', 0.0)}%  ·  Recall {high_crit.get('recall_pct', 0.0)}% ({high_crit.get('true_positives', 0)}/{high_crit.get('expected_total', 0)} cases)  ·  F1 {high_crit.get('f1_pct', 0.0)}%"),
            ("Suites", ", ".join(s["suite"] for s in res["suites"])),
            ("Target", f"{res.get('target_kind', res['mode'])} (upstream_validated={res.get('upstream_validated', False)})"),
            ("Missed", ", ".join(f"{x['suite']}:{x['id']}" for x in missed) or "none"),
            ("FP Traps", ", ".join(f"{x['suite']}:{x['id']}" for x in fp_traps) or "none"),
            ("Duration", f"{res['duration_s']}s"),
        ],
        accent=accent,
    )
    rows = []
    for s in res["suites"]:
        for c in s["expected_cases"]:
            rows.append([s["suite"], "TRUE POS", c.get("severity", "-"), c["module"], c["id"], "PASS" if c["detected"] else "FAIL"])
        for c in s["trap_cases"]:
            rows.append([s["suite"], "FP TRAP", c.get("severity", "-"), c["module"], c["id"], "PASS" if not c["false_positive"] else "FAIL"])
    print_table(["Suite", "Category", "Severity", "Component", "Benchmark Case", "Verdict"], rows, title="Real-World Case Breakdown")


def _percentage(value: str) -> float:
    """argparse type for 0-100 percentage gates."""
    try:
        pct = float(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(f"not a percentage: {value!r}")
    if not 0.0 <= pct <= 100.0:
        raise argparse.ArgumentTypeError(f"percentage must be within 0-100: {value!r}")
    return pct


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Web-Sentinel Real-World Benchmark Harness (Juice Shop / crAPI / DVWA)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Modes (reported distinctly; replica modes never claim upstream):\n"
            "  offline-replica  default, no Docker/internet, deterministic\n"
            "  local-live       --local-live: local replica servers on 127.0.0.1 scanned\n"
            "                   through the live --url harness path (plumbing check only)\n"
            "  live             --url <target>: your own Juice Shop/DVWA/crAPI instance\n"
            "\n"
            "Offline / local-live (all suites, critical gate at 100):\n"
            "  python benchmarks/realworld_benchmark.py --suite all --min-critical-recall 100\n"
            "  python benchmarks/realworld_benchmark.py --suite all --local-live --min-critical-recall 100\n"
            "\n"
            "Live targets (run them yourself; this harness never starts Docker):\n"
            "  OWASP Juice Shop:\n"
            "    docker run --rm -p 3000:3000 bkimminich/juice-shop\n"
            "    # register two users in the UI, then primary.json / secondary.json:\n"
            "    #   {\"type\": \"json_login\", \"login_url\": \"/rest/user/login\",\n"
            "    #    \"payload\": {\"email\": \"alice@example.com\", \"password\": \"<password>\"},\n"
            "    #    \"token_json_path\": \"authentication.token\",\n"
            "    #    \"verify_url\": \"/rest/user/whoami\"}\n"
            "    python benchmarks/realworld_benchmark.py --suite juiceshop \\\n"
            "      --url http://127.0.0.1:3000 --auth-profile primary.json \\\n"
            "      --auth-profile-secondary secondary.json --min-critical-recall 80 \\\n"
            "      --json reports/juice-live.json --json-summary reports/juice-summary.json\n"
            "  DVWA (create/reset the DB at /setup.php, set security level to low):\n"
            "    docker run --rm -p 4280:80 vulnerables/web-dvwa\n"
            "    # primary.json: multi_step CSRF login macro (GET /login.php, extract\n"
            "    # user_token, POST username/password/user_token={{...}}; see the\n"
            "    # _local_profiles('dvwa') shape in this file). Secondary is optional.\n"
            "    python benchmarks/realworld_benchmark.py --suite dvwa \\\n"
            "      --url http://127.0.0.1:4280 --auth-profile primary.json \\\n"
            "      --min-critical-recall 80 --json reports/dvwa-live.json\n"
            "  OWASP crAPI (multi-container; use the upstream compose file):\n"
            "    # git clone https://github.com/OWASP/crAPI && cd crAPI/deploy/docker\n"
            "    # docker compose up -d   # UI/API on http://127.0.0.1:8888\n"
            "    # create two users, then primary.json / secondary.json:\n"
            "    #   {\"type\": \"json_login\", \"login_url\": \"/identity/api/auth/login\",\n"
            "    #    \"payload\": {\"email\": \"alice@example.com\", \"password\": \"<password>\"},\n"
            "    #    \"token_json_path\": \"token\",\n"
            "    #    \"verify_url\": \"/identity/api/v2/user/dashboard\",\n"
            "    #    \"logout_url\": \"/identity/api/auth/logout\", \"logout_method\": \"POST\"}\n"
            "    # (secondary.json: same shape for the second user, without logout.)\n"
            "    python benchmarks/realworld_benchmark.py --suite crapi \\\n"
            "      --url http://127.0.0.1:8888 --auth-profile primary.json \\\n"
            "      --auth-profile-secondary secondary.json --min-critical-recall 80 \\\n"
            "      --json reports/crapi-live.json --json-summary reports/crapi-summary.json\n"
            "\n"
            "Live mode sends non-destructive DAST probes and BFLA write probes; only\n"
            "point it at your own instance or another explicitly authorized target."
        ),
    )
    parser.add_argument("--suite", choices=["all", "juiceshop", "crapi", "dvwa"], default="all", help="Benchmark suite to run (default: all)")
    parser.add_argument("--url", help="Live external target URL (e.g. http://127.0.0.1:3000 for Docker Juice Shop); single --suite only")
    parser.add_argument("--local-live", action="store_true", help="Local live validation: scan lightweight local replica servers (127.0.0.1) through the live harness path; NOT an upstream run")
    parser.add_argument("--auth-profile", help="Optional primary auth profile JSON path for live target")
    parser.add_argument("--auth-profile-secondary", help="Optional secondary auth profile JSON path for live target")
    parser.add_argument("--json", dest="json_out", help="Write detailed JSON scorecard (incl. compact summary) to path")
    parser.add_argument("--json-summary", dest="json_summary_out", help="Write only the compact JSON summary (per suite/severity, missed expected, FP traps) to path")
    parser.add_argument("--min-precision", type=_percentage, default=90.0, help="Minimum Precision %% gate (default: 90)")
    parser.add_argument("--min-recall", type=_percentage, default=85.0, help="Minimum Recall %% gate (default: 85)")
    parser.add_argument(
        "--min-critical-recall", type=_percentage, default=80.0,
        help="Minimum critical-only Recall %% gate (default: 80; use 100 for offline replicas)",
    )
    parser.add_argument("--timeout", type=float, default=6.0, help="Per-request HTTP timeout (seconds)")
    parser.add_argument("--threads", type=int, default=8, help="Worker thread count")
    parser.add_argument("-q", "--quiet", action="store_true", help="Compact single-line output")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    parser.add_argument("--verbose", action="store_true", help="Show live scanner module output")
    args = parser.parse_args(argv)

    if args.local_live and args.url:
        parser.error("--local-live and --url are mutually exclusive")
    if args.url and args.suite == "all":
        parser.error("When --url is specified, choose a single --suite: juiceshop, crapi, or dvwa.")
    configure_ui(no_color=args.no_color, quiet=False)
    prim = load_auth_profile(args.auth_profile) if args.auth_profile else None
    sec = load_auth_profile(args.auth_profile_secondary) if args.auth_profile_secondary else None

    res = run_realworld_benchmark(
        suite=args.suite,
        target_url=args.url,
        primary_profile=prim,
        secondary_profile=sec,
        timeout=args.timeout,
        threads=args.threads,
        verbose=args.verbose,
        local_live=args.local_live,
    )
    _print_scorecard(res, quiet=args.quiet)

    for out_path, payload, label in (
        (args.json_out, res, "Real-world benchmark JSON"),
        (args.json_summary_out,
         res.get("summary") or _build_summary(res.get("suites") or [], res.get("mode", ""), res["metrics"]),
         "Real-world benchmark JSON summary"),
    ):
        if not out_path:
            continue
        parent = os.path.dirname(os.path.abspath(out_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        if not args.quiet:
            print_info(f"{label} saved to: {out_path}")

    m = res["metrics"]
    critical_recall = float(m.get("critical_recall_pct", 0.0))
    if (
        m["precision_pct"] < args.min_precision
        or m["recall_pct"] < args.min_recall
        or critical_recall < args.min_critical_recall
    ):
        if not args.quiet:
            print_warning(
                "Benchmark gate failed "
                f"(required Precision>={args.min_precision}%, Recall>={args.min_recall}%, "
                f"Critical Recall>={args.min_critical_recall}%; got Precision={m['precision_pct']}%, "
                f"Recall={m['recall_pct']}%, Critical Recall={critical_recall}%; "
                f"missed={[(x['suite'], x['id']) for x in (res.get('summary') or {}).get('missed_expected') or []]}, "
                f"fp_traps={[(x['suite'], x['id']) for x in (res.get('summary') or {}).get('false_positive_traps') or []]})."
            )
        return 2
    if not args.quiet:
        print_success("All real-world accuracy, critical-recall & false-positive suppression gates PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
