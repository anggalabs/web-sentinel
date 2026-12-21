#!/usr/bin/env python3
"""
Real-World Benchmark Validation Harness for Web-Sentinel (Pure Stdlib).

Evaluates Web-Sentinel against external real-world vulnerable applications
(OWASP Juice Shop, OWASP crAPI, DVWA) via `--url`, AND includes faithful
pure-stdlib offline behavioral replicas (`--offline`, default when `--url` is
omitted) so CI, Windows, and Termux can verify real-world Precision, Recall,
F1, and False-Positive Trap Suppression without Docker or internet access.

Usage:
    # Offline faithful suites (Juice Shop + crAPI + DVWA behavioral replicas)
    python benchmarks/realworld_benchmark.py
    python benchmarks/realworld_benchmark.py --suite juiceshop --min-precision 95

    # Live external target (e.g. Docker container on localhost)
    python benchmarks/realworld_benchmark.py --suite juiceshop --url http://127.0.0.1:3000
    python benchmarks/realworld_benchmark.py --suite crapi --url http://127.0.0.1:8888 \
        --auth-profile primary.json --auth-profile-secondary secondary.json
"""

import argparse
import base64
import contextlib
import io
import json
import os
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
            tok = self._bearer()
            if tok == "tok-alice":
                self._send(200, json.dumps({"user": {"id": 101, "email": "alice@juice-sh.op"}}), "application/json")
            elif tok == "tok-bob":
                self._send(200, json.dumps({"user": {"id": 202, "email": "bob@juice-sh.op"}}), "application/json")
            else:
                self._send(401, json.dumps({"error": "Unauthorized"}), "application/json")
            return
        # Angular SPA catch-all fallback (FP trap for /.env, /.aws/credentials, etc.)
        self._send(200, _JS_SPA_SHELL)

    def do_POST(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(length, 32768)).decode("utf-8", "replace") if length else ""
        tok = self._bearer()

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
            if tok not in ("tok-alice", "tok-bob"):
                self._send(401, json.dumps({"errors": [{"message": "Unauthorized"}]}), "application/json")
                return
            # Properly isolated `me`: returns caller's own profile (must NOT trigger BOLA FP!)
            if "me" in q_str and "user(" not in q_str:
                prof = {"id": 101, "email": "alice@juice-sh.op", "role": "customer"} if tok == "tok-alice" else {"id": 202, "email": "bob@juice-sh.op", "role": "customer"}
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
# Suite 2 Offline Behavioral Replica: OWASP crAPI (OpenAPI + BOLA + BFLA + Token Replay)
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
    },
}


class _CrApiBehavioralHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    _tokens_alice = set()
    _tokens_bob = set()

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
        self._send(404, json.dumps({"error": "not found"}))

    def do_PUT(self):
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(min(length, 16384))
        tok = self._bearer()
        if parsed.path == "/identity/api/v2/admin/videos":
            # Vulnerable BFLA: any authenticated user (including secondary Bob) can invoke admin PUT
            if tok in type(self)._tokens_alice or tok in type(self)._tokens_bob:
                self._send(200, json.dumps({"updated": True}))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        self._send(404, json.dumps({"error": "not found"}))

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        tok = self._bearer()

        if path == "/":
            self._send(200, "<html><body><h1>crAPI Portal</h1></body></html>", "text/html; charset=utf-8")
            return
        if path == "/openapi.json":
            self._send(200, json.dumps(_CRAPI_OPENAPI), "application/json")
            return
        if path == "/identity/api/v2/vehicle":
            if tok in type(self)._tokens_alice:
                self._send(200, json.dumps([{"id": "veh-9001", "vin": "VINALICE9001"}]))
            elif tok in type(self)._tokens_bob:
                self._send(200, json.dumps([{"id": "veh-9002", "vin": "VINBOB9002"}]))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if path == "/identity/api/v2/vehicle/veh-9001":
            # Vulnerable BOLA: secondary user Bob can read Alice's vehicle object!
            if tok in type(self)._tokens_alice or tok in type(self)._tokens_bob:
                self._send(200, json.dumps({"id": "veh-9001", "owner": "alice@crapi.local", "vin": "VINALICE9001"}))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        if path == "/identity/api/v2/user/dashboard":
            # Properly isolated per user (FP trap: must NOT flag Alice/Bob differential!)
            if tok in type(self)._tokens_alice:
                self._send(200, json.dumps({"user": "alice", "email": "alice@crapi.local", "balance": 1200}))
            elif tok in type(self)._tokens_bob:
                self._send(200, json.dumps({"user": "bob", "email": "bob@crapi.local", "balance": 50}))
            else:
                self._send(401, json.dumps({"error": "unauthorized"}))
            return
        self._send(404, json.dumps({"error": "not found"}))


# =====================================================================================
# Suite 3 Offline Behavioral Replica: DVWA (Multi-Step CSRF Login + Fixation + DAST/CSRF)
# =====================================================================================

class _DvwaBehavioralHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    _authenticated_sids = set()
    _csrf_tokens = {}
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
                "<a href='/vulnerabilities/coincidence/?name=test'>Static Trap</a>"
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

def _score_suite(name: str, mode: str, target_url: str, expected_cases: list, trap_cases: list, findings: list, coverage: dict, duration_s: float) -> dict:
    tp = sum(1 for _, _, ok in expected_cases if ok)
    fn = sum(1 for _, _, ok in expected_cases if not ok)
    fp = sum(1 for _, _, trig in trap_cases if trig)
    tn = len(trap_cases) - fp
    precision = round((tp / (tp + fp)) * 100.0, 2) if (tp + fp) else 0.0
    recall = round((tp / len(expected_cases)) * 100.0, 2) if expected_cases else 0.0
    f1 = round((2 * precision * recall) / (precision + recall), 2) if (precision + recall) else 0.0
    trap_supp = round((tn / len(trap_cases)) * 100.0, 2) if trap_cases else 100.0
    return {
        "suite": name,
        "mode": mode,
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
        },
        "total_findings": len(findings),
        "coverage": coverage,
        "expected_cases": [{"id": cid, "module": mod, "detected": bool(ok)} for cid, mod, ok in expected_cases],
        "trap_cases": [{"id": cid, "module": mod, "false_positive": bool(trig)} for cid, mod, trig in trap_cases],
    }


def run_juiceshop_suite(
    target_url: str = None,
    primary_profile: dict = None,
    secondary_profile: dict = None,
    timeout: float = 6.0,
    threads: int = 8,
    verbose: bool = False,
) -> dict:
    """Benchmark Web-Sentinel against live OWASP Juice Shop or offline behavioral replica."""
    started = time.monotonic()
    srv = None
    mode = "live" if target_url else "offline-replica"
    if not target_url:
        srv, target_url = _start_server(_JuiceShopBehavioralHandler)
        primary_profile = {"type": "bearer", "token": "tok-alice"}
        secondary_profile = {"type": "bearer", "token": "tok-bob"}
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

    expected = [
        ("missing_security_headers", "Module 3", any("security headers" in t for t in titles)),
        ("js_template_sqli_search", "Module 4/9", any("sql injection" in t for t in titles)),
        ("swagger_ui_init_openapi", "Module 4", bool(api_res.get("specs_found"))),
        ("ftp_open_directory_listing", "Module 4", any("directory listing" in t and "/ftp" in l for t, l in zip(titles, locs))),
        ("prometheus_metrics_exposure", "Module 5/7", any("metrics" in t or "/metrics" in l for t, l in zip(titles, locs))),
    ]
    traps = [
        ("trap_robots_txt_not_vuln", "Reporter", any("/robots.txt" in l and "sensitive path" in t for t, l in zip(titles, locs))),
        ("trap_security_txt_not_vuln", "Reporter", any("security.txt" in l and "sensitive path" in t for t, l in zip(titles, locs))),
        ("trap_spa_catchall_env", "Module 5/7", any("/.env" in l for l in locs)),
        ("trap_spa_catchall_aws", "Module 5", any("/.aws/credentials" in l for l in locs)),
    ]
    if mode == "offline-replica":
        gql_findings = [f for f in ((auth_res or {}).get("findings") or []) if "graphql" in str(f.get("name", "")).lower()]
        expected.append((
            "graphql_arg_aware_user_bola",
            "Module 12",
            any("user(id: 101)" in str(f.get("evidence", "")) for f in gql_findings),
        ))
        traps.append((
            "trap_graphql_isolated_me_no_fp",
            "Module 12",
            any("'me'" in str(f.get("evidence", "")) for f in gql_findings),
        ))

    return _score_suite("juiceshop", mode, target_url, expected, traps, findings, cov, time.monotonic() - started)


def run_crapi_suite(
    target_url: str = None,
    primary_profile: dict = None,
    secondary_profile: dict = None,
    timeout: float = 6.0,
    threads: int = 8,
    verbose: bool = False,
) -> dict:
    """Benchmark Web-Sentinel against live OWASP crAPI or offline behavioral replica."""
    started = time.monotonic()
    srv = None
    mode = "live" if target_url else "offline-replica"
    if not target_url:
        srv, target_url = _start_server(_CrApiBehavioralHandler)
        primary_profile = {
            "type": "json_login",
            "login_url": "/identity/api/auth/login",
            "payload": {"email": "alice@crapi.local", "password": "pw1"},
            "token_json_path": "token",
            "verify_url": "/identity/api/v2/user/dashboard",
            "logout_url": "/identity/api/auth/logout",
            "logout_method": "POST",
        }
        secondary_profile = {
            "type": "json_login",
            "login_url": "/identity/api/auth/login",
            "payload": {"email": "bob@crapi.local", "password": "pw2"},
            "token_json_path": "token",
            "verify_url": "/identity/api/v2/user/dashboard",
        }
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

                auth_res = run_auth_audit(
                    target_url,
                    primary_session=sess,
                    primary_profile=primary_profile,
                    secondary_profile=secondary_profile,
                    candidate_urls=[f"{target_url}/identity/api/v2/user/dashboard"],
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
    expected = [
        ("openapi_spec_discovery", "Module 4", bool(api_res.get("specs_found"))),
        ("cross_account_vehicle_bola", "Module 12", any("bola" in str(f.get("name", "")).lower() and "veh-9001" in str(f.get("url", "")) for f in auth_findings)),
        ("admin_put_bfla_confirmed", "Module 12", any("bfla" in str(f.get("name", "")).lower() and f.get("confidence") == "confirmed" for f in auth_findings)),
        ("post_logout_token_replay", "Module 12", any("post-logout" in str(f.get("name", "")).lower() for f in auth_findings)),
    ]
    traps = [
        ("trap_isolated_user_dashboard_no_fp", "Module 12", any("dashboard" in str(f.get("url", "")) and "access control" in str(f.get("name", "")).lower() for f in auth_findings)),
    ]
    return _score_suite("crapi", mode, target_url, expected, traps, findings, cov, time.monotonic() - started)


def run_dvwa_suite(
    target_url: str = None,
    primary_profile: dict = None,
    timeout: float = 6.0,
    threads: int = 8,
    verbose: bool = False,
) -> dict:
    """Benchmark Web-Sentinel against live DVWA or offline behavioral replica."""
    started = time.monotonic()
    srv = None
    mode = "live" if target_url else "offline-replica"
    if not target_url:
        srv, target_url = _start_server(_DvwaBehavioralHandler)
        primary_profile = {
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
        }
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

                write_ops = [
                    {"method": "POST", "url": f"{target_url}/vulnerabilities/csrf/", "raw_path": "/vulnerabilities/csrf/", "sample_body": {"password_new": "demo"}}
                ] if mode == "offline-replica" else []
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
    expected = [
        ("multistep_csrf_login_macro", "core.auth", bool(auth_login_res.get("authenticated"))),
        ("session_fixation_unrotated_sid", "Module 12", any("session fixation" in str(f.get("name", "")).lower() for f in auth_findings)),
        ("reflected_xss_causal", "Module 9", any("xss" in str(f.get("type", "")).lower() and "/xss_r" in str(f.get("url", "")) for f in dast_findings)),
        ("error_based_sqli", "Module 9", any("sql injection" in str(f.get("type", "")).lower() for f in dast_findings)),
        ("samesite_cookie_hygiene", "Module 12", any("samesite" in str(f.get("name", "")).lower() for f in auth_findings)),
    ]
    if mode == "offline-replica":
        expected.append((
            "active_csrf_missing_enforcement",
            "Module 12",
            any("missing anti-csrf" in str(f.get("name", "")).lower() for f in auth_findings),
        ))
    traps = [
        (
            "trap_static_canary_coincidence_suppressed",
            "Module 9",
            any("/coincidence" in str(f.get("url", "")) for f in dast_findings),
        ),
    ]
    return _score_suite("dvwa", mode, target_url, expected, traps, findings, cov, time.monotonic() - started)


def run_realworld_benchmark(
    suite: str = "all",
    target_url: str = None,
    primary_profile: dict = None,
    secondary_profile: dict = None,
    timeout: float = 6.0,
    threads: int = 8,
    verbose: bool = False,
) -> dict:
    """Run one or all real-world benchmark suites and aggregate Precision/Recall/F1 metrics."""
    started = time.monotonic()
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
            target_url=target_url, primary_profile=primary_profile,
            timeout=timeout, threads=threads, verbose=verbose,
        ),
    }

    if target_url and suite == "all":
        raise ValueError("When --url is specified, choose a single --suite: juiceshop, crapi, or dvwa.")

    chosen = ["juiceshop", "crapi", "dvwa"] if suite == "all" else [suite]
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

    return {
        "duration_s": round(time.monotonic() - started, 2),
        "mode": "live" if target_url else "offline-replica",
        "metrics": {
            "true_positives": tp,
            "false_negatives": fn,
            "expected_total": exp_total,
            "false_positives_on_traps": fp,
            "traps_total": traps_total,
            "precision_pct": precision,
            "recall_pct": recall,
            "f1_pct": f1,
            "trap_suppression_pct": trap_supp,
        },
        "suites": suite_results,
    }


def _print_scorecard(res: dict, quiet: bool = False):
    m = res["metrics"]
    if quiet:
        print(
            f"mode={res['mode']} precision={m['precision_pct']}% recall={m['recall_pct']}% "
            f"f1={m['f1_pct']}% traps_suppressed={m['trap_suppression_pct']}% ({res['duration_s']}s)"
        )
        return

    accent = Colors.GREEN if (m["precision_pct"] >= 95 and m["recall_pct"] >= 90) else Colors.YELLOW
    print_kv_panel(
        f"Web-Sentinel Real-World Benchmark ({res['mode']})",
        [
            ("Precision", f"{style(str(m['precision_pct']) + '%', Colors.GREEN if m['precision_pct'] >= 95 else Colors.YELLOW, Colors.BOLD)}  (TP={m['true_positives']}, FP={m['false_positives_on_traps']})"),
            ("Recall", f"{style(str(m['recall_pct']) + '%', Colors.GREEN if m['recall_pct'] >= 90 else Colors.YELLOW, Colors.BOLD)}  ({m['true_positives']}/{m['expected_total']} real-world cases)"),
            ("F1 Score", f"{m['f1_pct']}%  ·  Trap Suppression: {m['trap_suppression_pct']}% ({m['traps_total'] - m['false_positives_on_traps']}/{m['traps_total']})"),
            ("Suites", ", ".join(s["suite"] for s in res["suites"])),
            ("Duration", f"{res['duration_s']}s"),
        ],
        accent=accent,
    )
    rows = []
    for s in res["suites"]:
        for c in s["expected_cases"]:
            rows.append([s["suite"], "TRUE POS", c["module"], c["id"], "PASS" if c["detected"] else "FAIL"])
        for c in s["trap_cases"]:
            rows.append([s["suite"], "FP TRAP", c["module"], c["id"], "PASS" if not c["false_positive"] else "FAIL"])
    print_table(["Suite", "Category", "Component", "Benchmark Case", "Verdict"], rows, title="Real-World Case Breakdown")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Web-Sentinel Real-World Benchmark Harness (Juice Shop / crAPI / DVWA)")
    parser.add_argument("--suite", choices=["all", "juiceshop", "crapi", "dvwa"], default="all", help="Benchmark suite to run (default: all)")
    parser.add_argument("--url", help="Live external target URL (e.g. http://127.0.0.1:3000 for Docker Juice Shop)")
    parser.add_argument("--auth-profile", help="Optional primary auth profile JSON path for live target")
    parser.add_argument("--auth-profile-secondary", help="Optional secondary auth profile JSON path for live target")
    parser.add_argument("--json", dest="json_out", help="Write detailed JSON scorecard to path")
    parser.add_argument("--min-precision", type=float, default=90.0, help="Minimum Precision %% gate (default: 90)")
    parser.add_argument("--min-recall", type=float, default=85.0, help="Minimum Recall %% gate (default: 85)")
    parser.add_argument("--timeout", type=float, default=6.0, help="Per-request HTTP timeout (seconds)")
    parser.add_argument("--threads", type=int, default=8, help="Worker thread count")
    parser.add_argument("-q", "--quiet", action="store_true", help="Compact single-line output")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    parser.add_argument("--verbose", action="store_true", help="Show live scanner module output")
    args = parser.parse_args(argv)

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
    )
    _print_scorecard(res, quiet=args.quiet)

    if args.json_out:
        parent = os.path.dirname(os.path.abspath(args.json_out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2)
        if not args.quiet:
            print_info(f"Real-world benchmark JSON saved to: {args.json_out}")

    m = res["metrics"]
    if m["precision_pct"] < args.min_precision or m["recall_pct"] < args.min_recall:
        if not args.quiet:
            print_warning(
                f"Benchmark gate failed (required Precision>={args.min_precision}%, Recall>={args.min_recall}%)."
            )
        return 2
    if not args.quiet:
        print_success("All real-world accuracy & false-positive suppression gates PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
