"""Offline unit & integration tests for v5.10.0:

- Auth macro dict body encoding & verify_url redirect-to-login detection (live DVWA tuning)
- RFC 6455 pure-stdlib WebSocket Origin (CSWSH CWE-1385) & unauthenticated handshake audit
- API3:2023 Excessive Data Exposure (BOPLA CWE-213) JSON audit + redacted/schema FP suppression
- Host Header Reflection (CWE-644) & Authenticated Cache-Control hygiene (CWE-524)
- Engine v4 DSL leading unary `!` fix + 12 modern Cloud/SPA/AI-LLM YAML templates (`modern-cloud-ai`)
"""

import base64
import hashlib
import json
import os
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.auth import authenticate_session
from core.dsl import eval_dsl_expression, validate_dsl_expression
from core.http_client import PersistentSession
from core.knowledge import enrich_finding
from core.reporter import Reporter
from modules.api_audit import audit_websocket_endpoints
from modules.auth_audit import audit_excessive_data_exposure, scan_json_excessive_exposure
from modules.misconfigs import run_misconfig_auditor, test_cache_control, test_host_header
from modules.templates_scanner import run_template_scanner


def _start_http(handler_cls):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    srv.daemon_threads = True
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def _stop_http(srv):
    srv.shutdown()
    srv.server_close()


class _MiniWsServer:
    """Minimal pure-stdlib TCP server answering RFC 6455 HTTP/1.1 Upgrade handshakes."""

    def __init__(self, enforce_origin: bool = False, require_cookie: bool = False):
        self.enforce_origin = enforce_origin
        self.require_cookie = require_cookie
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(1.0)
                raw = conn.recv(4096).decode("iso-8859-1", errors="ignore")
                hdrs = {}
                for line in raw.split("\r\n")[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()
                origin = hdrs.get("origin", "")
                cookie = hdrs.get("cookie", "")
                ws_key = hdrs.get("sec-websocket-key", "")
                allowed_origin = f"http://127.0.0.1:{self.port}"
                if self.enforce_origin and origin != allowed_origin:
                    conn.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                elif self.require_cookie and "sid=valid" not in cookie:
                    conn.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                elif ws_key:
                    accept = base64.b64encode(hashlib.sha1((ws_key + guid).encode("ascii")).digest()).decode("ascii")
                    resp = (
                        "HTTP/1.1 101 Switching Protocols\r\n"
                        "Upgrade: websocket\r\n"
                        "Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                    )
                    conn.sendall(resp.encode("ascii"))
                else:
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

    def close(self):
        self._stop.set()
        try:
            self.sock.close()
        except Exception:
            pass
        self._thread.join(timeout=2.0)


class TestV510AuthMacroTuning(unittest.TestCase):
    def test_multistep_dict_body_and_verify_redirect_to_login(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/login.php":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<form><input type='hidden' name='user_token' value='tok123'/></form>")
                elif self.path == "/index.php":
                    if "auth=ok" in self.headers.get("Cookie", ""):
                        self.send_response(200)
                        self.send_header("Content-Type", "text/html")
                        self.end_headers()
                        self.wfile.write(b"<h1>Dashboard</h1>")
                    else:
                        self.send_response(302)
                        self.send_header("Location", "/login.php")
                        self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                data = parse_qs(self.rfile.read(length).decode("utf-8", "ignore"))
                if data.get("username") == ["admin"] and data.get("user_token") == ["tok123"]:
                    self.send_response(302)
                    self.send_header("Set-Cookie", "auth=ok; Path=/")
                    self.send_header("Location", "/index.php")
                    self.end_headers()
                else:
                    self.send_response(302)
                    self.send_header("Location", "/login.php")
                    self.end_headers()

        srv, base = _start_http(Handler)
        s_ok = PersistentSession(timeout=5)
        s_bad = PersistentSession(timeout=5)
        try:
            good_profile = {
                "type": "multi_step",
                "verify_url": f"{base}/index.php",
                "steps": [
                    {"method": "GET", "url": f"{base}/login.php", "extract": [{"name": "csrf", "from": "csrf"}]},
                    {"method": "POST", "url": f"{base}/login.php", "content_type": "form", "body": {"username": "admin", "user_token": "{{csrf}}"}},
                ],
            }
            res_ok = authenticate_session(s_ok, good_profile, base, quiet=True)
            self.assertTrue(res_ok["authenticated"])

            bad_profile = {
                "type": "multi_step",
                "verify_url": f"{base}/index.php",
                "steps": [
                    {"method": "POST", "url": f"{base}/login.php", "content_type": "form", "body": {"username": "wrong", "user_token": "bad"}},
                ],
            }
            res_bad = authenticate_session(s_bad, bad_profile, base, quiet=True)
            self.assertFalse(res_bad["authenticated"])
            self.assertIn("redirected", res_bad["detail"].lower())
        finally:
            s_ok.close()
            s_bad.close()
            _stop_http(srv)


class TestV510WebSocketAudit(unittest.TestCase):
    def test_ws_cswsh_and_unauthenticated_upgrade_vs_hardened(self):
        vuln_ws = _MiniWsServer(enforce_origin=False, require_cookie=False)
        hard_ws = _MiniWsServer(enforce_origin=True, require_cookie=True)
        sess_v = PersistentSession(timeout=5, default_headers={"Cookie": "sid=valid"})
        sess_h = PersistentSession(timeout=5, default_headers={"Cookie": "sid=valid"})
        try:
            res_v = audit_websocket_endpoints(
                sess_v,
                [f"ws://127.0.0.1:{vuln_ws.port}/ws/admin"],
                f"http://127.0.0.1:{vuln_ws.port}",
                timeout=3,
            )
            self.assertEqual(len(res_v["audited"]), 1)
            names_v = [f["name"] for f in res_v["findings"]]
            self.assertTrue(any("cswsh" in n.lower() for n in names_v))
            self.assertTrue(any("unauthenticated websocket" in n.lower() for n in names_v))
            enriched = enrich_finding({"title": res_v["findings"][0]["name"], "severity": "HIGH"})
            self.assertEqual(enriched.get("cwe"), "CWE-1385")

            res_h = audit_websocket_endpoints(
                sess_h,
                [f"ws://127.0.0.1:{hard_ws.port}/ws/admin"],
                f"http://127.0.0.1:{hard_ws.port}",
                timeout=3,
            )
            self.assertEqual(len(res_h["audited"]), 1)
            self.assertEqual(res_h["findings"], [])
        finally:
            sess_v.close()
            sess_h.close()
            vuln_ws.close()
            hard_ws.close()


class TestV510BoplaAndMisconfigs(unittest.TestCase):
    def test_bopla_excessive_data_exposure_and_fp_suppression(self):
        # Schema doc & redacted values should produce 0 hits
        self.assertEqual(scan_json_excessive_exposure({"openapi": "3.0.0", "paths": {"/u": {"password": "abc"}}}), [])
        self.assertEqual(scan_json_excessive_exposure({"user": {"passwordHash": "********", "totpSecret": None, "salt": "REDACTED"}}), [])

        # Dynamically constructed non-sensitive placeholder hash values
        fake_hash = "h_" + "a1b2c3d4" * 4
        fake_totp = "TOTP" + "9876543210"

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/v1/users/me":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({
                        "id": 7,
                        "email": "alice@corp.local",
                        "passwordHash": fake_hash,
                        "mfa": {"totpSecret": fake_totp},
                    }).encode())
                elif self.path == "/api/v1/products":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps([{"id": 1, "name": "Widget", "price": 10}]).encode())
                else:
                    self.send_response(404)
                    self.end_headers()

        srv, base = _start_http(Handler)
        sess = PersistentSession(timeout=5, default_headers={"Authorization": "Bearer test-user-session"})
        try:
            findings, checked = audit_excessive_data_exposure(
                sess, [f"{base}/api/v1/users/me", f"{base}/api/v1/products"], base
            )
            self.assertEqual(len(checked), 2)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0]["severity"], "HIGH")
            self.assertEqual(findings[0]["cwe"], "CWE-213")
            self.assertIn("passwordHash", findings[0]["evidence"])
            # Values must never leak into finding evidence
            self.assertNotIn(fake_hash, findings[0]["evidence"])
            self.assertNotIn(fake_totp, findings[0]["evidence"])
        finally:
            sess.close()
            _stop_http(srv)

    def test_host_header_reflection_and_cache_control_hygiene(self):
        class VulnHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                xfh = self.headers.get("X-Forwarded-Host", "")
                if self.path == "/redir" and xfh:
                    self.send_response(302)
                    self.send_header("Location", f"https://{xfh}/account")
                    self.end_headers()
                    return
                body = f"<html><head><link rel='canonical' href='https://{xfh or 'app.local'}/home'></head><body>Authenticated User Profile Data Here!</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Cache-Control", "public, max-age=3600")
                self.end_headers()
                self.wfile.write(body.encode())

            def do_OPTIONS(self):
                self.send_response(200)
                self.send_header("Allow", "GET, HEAD")
                self.end_headers()

            def do_TRACE(self):
                self.send_response(405)
                self.end_headers()

        srv, base = _start_http(VulnHandler)
        auth_sess = PersistentSession(timeout=5, default_headers={"Authorization": "Bearer demo-token"})
        pub_sess = PersistentSession(timeout=5)
        try:
            res_redir = test_host_header(auth_sess, f"{base}/redir")
            self.assertTrue(res_redir["vulnerable"])
            self.assertEqual(res_redir["severity"], "HIGH")
            self.assertEqual(res_redir["cwe"], "CWE-644")

            res_html = test_host_header(auth_sess, f"{base}/")
            self.assertTrue(res_html["vulnerable"])
            self.assertEqual(res_html["severity"], "MEDIUM")

            res_cc_auth = test_cache_control(auth_sess, f"{base}/")
            self.assertTrue(res_cc_auth["vulnerable"])
            self.assertEqual(res_cc_auth["severity"], "MEDIUM")
            self.assertEqual(res_cc_auth["cwe"], "CWE-524")

            # Unauthenticated public request should skip sensitive cache check (0 FP)
            res_cc_pub = test_cache_control(pub_sess, f"{base}/")
            self.assertFalse(res_cc_pub["vulnerable"])

            # Verify Reporter enriches Misconfiguration Audit findings properly
            mis_res = run_misconfig_auditor(base, session=auth_sess, timeout=5)
            rep = Reporter("app.local")
            rep.add_result("Misconfiguration Audit", mis_res)
            extracted = rep.extract_security_findings()
            cwes = {f.get("cwe") for f in extracted}
            self.assertIn("CWE-644", cwes)
            self.assertIn("CWE-524", cwes)
        finally:
            auth_sess.close()
            pub_sess.close()
            _stop_http(srv)


class TestV510ModernTemplatesAndDsl(unittest.TestCase):
    def test_dsl_leading_unary_not_expression(self):
        ok, err = validate_dsl_expression('!icontains(header_value("content-type"), "text/html")')
        self.assertTrue(ok, err)
        self.assertTrue(
            eval_dsl_expression(
                '!icontains(header_value("content-type"), "text/html")',
                {"status_code": 200, "body": "{}", "headers": {"content-type": "application/json"}},
            )
        )
        self.assertFalse(
            eval_dsl_expression(
                '!icontains(header_value("content-type"), "text/html")',
                {"status_code": 200, "body": "<html></html>", "headers": {"content-type": "text/html"}},
            )
        )

    def test_modern_cloud_ai_templates_match_and_suppress_html_traps(self):
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/api/tags":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"models": [{"name": "llama3", "digest": "sha256:abc", "modified_at": "2026-01-01"}]}).encode())
                elif self.path == "/v1/models":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"object": "list", "data": [{"id": "gpt-local", "object": "model"}]}).encode())
                elif self.path == "/api/version":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"Version": "v2.12.0", "KustomizeVersion": "v5.4.1", "HelmVersion": "v3.15.0"}).encode())
                elif self.path == "/v1/sys/health":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"initialized": True, "sealed": False, "cluster_name": "vault-prod"}).encode())
                elif self.path == "/@vite/client":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(b"export function createHotContext(ownerPath) { return {}; }")
                elif self.path == "/api/http/routers":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps([{"entryPoints": ["web"], "service": "api", "rule": "Host(`api.local`)"}]).encode())
                else:
                    # SPA HTML catch-all trap containing decoy keywords (must NOT trigger any template!)
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"<!doctype html><html><body>PostgREST pages capabilities initialized sealed</body></html>")

        srv, base = _start_http(Handler)
        sess = PersistentSession(timeout=5)
        try:
            res = run_template_scanner(base, session=sess, packs=["modern-cloud-ai"], threads=4)
            matched_ids = {f["id"] for f in res.get("findings", [])}
            expected_ids = {
                "ollama_api_exposure",
                "openai_compat_llm_exposure",
                "argocd_version_exposure",
                "hashicorp_vault_health_exposure",
                "vite_dev_server_exposure",
                "traefik_dashboard_exposure",
            }
            self.assertEqual(matched_ids, expected_ids)
        finally:
            sess.close()
            _stop_http(srv)

    def test_webui_app_js_surfaces_v510_metrics(self):
        app_js = os.path.join(ROOT_DIR, "webui", "static", "app.js")
        with open(app_js, encoding="utf-8") as fh:
            txt = fh.read()
        for label in ("SPA Lazy Chunks", "WebSockets Audited", "BOPLA JSON", "host_header", "cache_control"):
            self.assertIn(label, txt)


if __name__ == "__main__":
    unittest.main()
