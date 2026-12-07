"""Offline unit & integration tests for Priority 1 Advanced Features:
- OAST local callback listener + Blind SSRF + Cloud IMDS SSRF + Blind XXE + OAST Template matcher
- OpenAPI YAML discovery & REST path-parameter DAST vectors
- Auth pre-login CSRF extraction & automatic 401 session refresh
- Module 12 Active JWT `alg:none` verification, untrusted jwk/jku check, BOLA/IDOR & BFLA
- Compliance Knowledge Base mappings (SSRF, XXE, BOLA, BFLA)
"""

import base64
import json
import os
import re
import sys
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.auth import authenticate_session
from core.http_client import PersistentSession
from core.knowledge import enrich_finding
from core.oast import OastClient
from modules.api_audit import parse_openapi_spec, run_api_discovery
from modules.auth_audit import audit_jwt_token, run_auth_audit
from modules.dast_scanner import run_dast_audit
from modules.templates_scanner import evaluate_template


def _make_jwt(header: dict, payload: dict, sig: str = "validSig1234567890") -> str:
    b64 = lambda obj: base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
    return f"{b64(header)}.{b64(payload)}.{sig}"


class Priority1MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    valid_token_a = ""
    valid_token_b = ""

    def log_message(self, fmt, *args):
        return

    def _send(self, status, body="", headers=None):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if raw and self.command != "HEAD":
            self.wfile.write(raw)

    def _bearer(self) -> str:
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _is_alg_none(self, tok: str) -> bool:
        parts = tok.split(".")
        if len(parts) != 3:
            return False
        try:
            pad = parts[0] + "=" * (-len(parts[0]) % 4)
            hdr = json.loads(base64.urlsafe_b64decode(pad).decode())
            return str(hdr.get("alg", "")).lower() == "none"
        except Exception:
            return False

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        tok = self._bearer()

        # 1. OpenAPI YAML specification (no JSON spec served)
        if path == "/openapi.yaml":
            yaml_spec = (
                "openapi: 3.0.3\n"
                "info:\n"
                "  title: Priority1 YAML API\n"
                "  version: '1.0'\n"
                "paths:\n"
                "  /api/items/{item_id}:\n"
                "    get:\n"
                "      summary: Fetch item\n"
                "    delete:\n"
                "      summary: Delete item without security\n"
                "  /api/orders/{order_id}:\n"
                "    get:\n"
                "      summary: Fetch order\n"
                "  /api/orders/delete:\n"
                "    post:\n"
                "      summary: Bulk delete\n"
            )
            self._send(200, yaml_spec, {"Content-Type": "application/yaml"})
            return

        # 2. Vulnerable REST path segment SQLi endpoint
        if path.startswith("/api/items/"):
            item_val = path.split("/api/items/", 1)[1]
            if "'" in item_val or "%27" in item_val:
                self._send(500, "SQL syntax error near MySQL query", {"Content-Type": "text/plain"})
            else:
                self._send(200, json.dumps({"id": item_val, "name": "Widget"}), {"Content-Type": "application/json"})
            return

        # 3. SSRF endpoints (OAST callback + Cloud IMDS)
        if path == "/fetch":
            target_u = (qs.get("url") or [""])[0]
            if target_u.startswith("http://127.0.0.1:"):
                try:
                    urllib.request.urlopen(target_u, timeout=2).read()
                except Exception:
                    pass
                self._send(200, "fetched", {"Content-Type": "text/plain"})
                return
            self._send(200, "ok", {"Content-Type": "text/plain"})
            return

        if path == "/imds":
            target_u = (qs.get("endpoint") or [""])[0]
            if "169.254.169.254" in target_u:
                self._send(200, "ami-id: ami-0123456\ninstance-id: i-0abcdef", {"Content-Type": "text/plain"})
            else:
                self._send(200, "no metadata", {"Content-Type": "text/plain"})
            return

        # 4. Pre-login CSRF form
        if path == "/login-page":
            html = '<form><input type="hidden" name="csrf_tok" value="csrf-secret-99"></form>'
            self._send(200, html, {"Content-Type": "text/html", "Set-Cookie": "pre_csrf=xyz; Path=/"})
            return

        # 5. Auto-refresh test protected endpoint
        if path == "/api/session-check":
            if tok == "fresh-refreshed-token":
                self._send(200, json.dumps({"ok": True}), {"Content-Type": "application/json"})
            else:
                self._send(401, json.dumps({"error": "expired"}), {"Content-Type": "application/json"})
            return

        # 6. Active JWT alg:none vulnerable endpoint
        if path == "/api/admin-check":
            if tok == self.valid_token_a or self._is_alg_none(tok):
                self._send(200, json.dumps({"admin": True, "secret_panel": "enabled"}), {"Content-Type": "application/json"})
            else:
                self._send(401, json.dumps({"error": "unauthorized"}), {"Content-Type": "application/json"})
            return

        # 7. BOLA/IDOR endpoints: collection + object + public catalog
        if path == "/api/orders":
            if tok == self.valid_token_a:
                self._send(200, json.dumps([{"id": 101, "item": "Laptop"}]), {"Content-Type": "application/json"})
            else:
                self._send(401, json.dumps({"error": "unauthorized"}), {"Content-Type": "application/json"})
            return

        if path == "/api/orders/101":
            if tok in (self.valid_token_a, self.valid_token_b):
                # Vulnerable BOLA: User B gets User A's private order 101!
                self._send(
                    200,
                    json.dumps({"id": 101, "owner": "alice", "address": "Secret St 1", "total": 999}),
                    {"Content-Type": "application/json"},
                )
            else:
                self._send(401, json.dumps({"error": "unauthorized"}), {"Content-Type": "application/json"})
            return

        if path == "/api/public/catalog/1":
            # Intentionally public -> must NOT be flagged as BOLA!
            self._send(200, json.dumps({"id": 1, "product": "Public Item"}), {"Content-Type": "application/json"})
            return

        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        path = urlparse(self.path).path

        if path == "/xml-import":
            # Simulate XML parser resolving external entity URL over HTTP
            m = re.search(r'SYSTEM\s+"(http://127\.0\.0\.1:[^"]+)"', raw)
            if m:
                try:
                    urllib.request.urlopen(m.group(1), timeout=2).read()
                except Exception:
                    pass
            self._send(200, "<status>imported</status>", {"Content-Type": "application/xml"})
            return

        if path == "/csrf-login":
            if "csrf_tok=csrf-secret-99" in raw and "pre_csrf=xyz" in self.headers.get("Cookie", ""):
                self._send(200, json.dumps({"access_token": "expired-initial-token"}), {"Content-Type": "application/json"})
            else:
                self._send(403, "CSRF mismatch")
            return

        if path == "/api/refresh":
            self._send(200, json.dumps({"access_token": "fresh-refreshed-token"}), {"Content-Type": "application/json"})
            return

        if path == "/api/login-user":
            data = json.loads(raw or "{}")
            u = data.get("username")
            if u == "alice":
                self._send(200, json.dumps({"token": self.valid_token_a}), {"Content-Type": "application/json"})
            elif u == "bob":
                self._send(200, json.dumps({"token": self.valid_token_b}), {"Content-Type": "application/json"})
            else:
                self._send(401, '{"error":"invalid"}', {"Content-Type": "application/json"})
            return

        if path == "/api/orders/delete":
            # Missing auth middleware -> returns 400 validation error instead of 401/403 (BFLA!)
            self._send(400, json.dumps({"error": "missing order_id"}), {"Content-Type": "application/json"})
            return

        self._send(404, "Not found")


class Priority1AdvancedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Priority1MockHandler.valid_token_a = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "alice", "exp": 4102444800})
        Priority1MockHandler.valid_token_b = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "bob", "exp": 4102444800})
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Priority1MockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_oast_blind_ssrf_imds_xxe_and_oast_template(self):
        with OastClient(listen_addr="127.0.0.1:0") as oast:
            self.assertTrue(oast.enabled)
            dast_res = run_dast_audit(
                self.base_url,
                discovered_endpoints=[
                    f"{self.base_url}/fetch?url=https://example.com",
                    f"{self.base_url}/imds?endpoint=https://example.com",
                ],
                discovered_forms=[{"action": f"{self.base_url}/xml-import", "method": "POST", "inputs": [{"name": "data"}]}],
                enable_blind=False,
                oast_client=oast,
            )
            types = {f["type"] for f in dast_res["findings"]}
            self.assertIn("Server-Side Request Forgery (Blind OAST)", types)
            self.assertIn("Server-Side Request Forgery (SSRF - Cloud Metadata)", types)
            self.assertIn("XML External Entity Injection (Blind XXE)", types)

            oast_tpl = {
                "id": "oast_ssrf_probe",
                "name": "OAST SSRF Template",
                "severity": "HIGH",
                "request": {"method": "GET", "path": "/fetch?url={{oast-url}}"},
                "matchers": [{"type": "oast"}],
            }
            with PersistentSession(timeout=5.0) as sess:
                hit = evaluate_template(sess, self.base_url, oast_tpl, oast_client=oast)
                self.assertIsNotNone(hit)
                self.assertEqual(hit["id"], "oast_ssrf_probe")
                skipped = evaluate_template(sess, self.base_url, oast_tpl, oast_client=None)
                self.assertIsNone(skipped)

    def test_openapi_yaml_discovery_and_path_vector_dast(self):
        api_res = run_api_discovery(self.base_url)
        self.assertEqual(len(api_res["specs_found"]), 1)
        self.assertEqual(api_res["specs_found"][0]["title"], "Priority1 YAML API")
        self.assertTrue(any(v.get("content_type") == "path" and v.get("param") == "item_id" for v in api_res["api_vectors"]))
        self.assertTrue(any("{order_id}" in t["template"] for t in api_res["resource_templates"]))

        dast_res = run_dast_audit(
            self.base_url,
            api_vectors=[v for v in api_res["api_vectors"] if v.get("param") == "item_id"],
            enable_blind=False,
        )
        self.assertTrue(any(f["type"] == "SQL Injection (Error-Based)" and f["param"] == "item_id" for f in dast_res["findings"]))

    def test_auth_prelogin_csrf_and_auto_401_refresh(self):
        profile = {
            "type": "form_login",
            "pre_login_url": "/login-page",
            "login_url": "/csrf-login",
            "payload": {"username": "alice", "password": "secret"},
            "token_json_path": "access_token",
            "refresh_url": "/api/refresh",
            "refresh_token_json_path": "access_token",
        }
        with PersistentSession(timeout=5.0, use_cookie_jar=True) as sess:
            auth_res = authenticate_session(sess, profile, self.base_url)
            self.assertTrue(auth_res["authenticated"])
            self.assertIn("expired-initial-token", sess.default_headers.get("Authorization", ""))
            # First call returns 401 -> session auto-refreshes via /api/refresh -> retries and succeeds 200
            resp = sess.request("GET", f"{self.base_url}/api/session-check")
            self.assertEqual(resp["status"], 200)
            self.assertIn("fresh-refreshed-token", sess.default_headers.get("Authorization", ""))

    def test_module12_active_jwt_jku_bola_and_bfla(self):
        jku_jwt = _make_jwt(
            {"alg": "RS256", "jku": "https://evil.example/jwks.json"},
            {"sub": "alice", "exp": 4102444800},
        )
        passive_hits = audit_jwt_token(jku_jwt, source="Header:X-JWT")
        self.assertTrue(any("jwk/jku/x5u" in f["name"] for f in passive_hits))

        api_res = run_api_discovery(self.base_url)
        with PersistentSession(
            timeout=5.0,
            default_headers={"Authorization": f"Bearer {Priority1MockHandler.valid_token_a}"},
            use_cookie_jar=True,
        ) as p_sess:
            sec_profile = {
                "type": "json_login",
                "login_url": "/api/login-user",
                "payload": {"username": "bob"},
                "token_json_path": "token",
            }
            res = run_auth_audit(
                self.base_url,
                primary_session=p_sess,
                secondary_profile=sec_profile,
                candidate_urls=[f"{self.base_url}/api/admin-check", f"{self.base_url}/api/public/catalog/1"],
                api_endpoints=api_res["endpoints"],
                resource_templates=api_res["resource_templates"],
                write_operations=api_res["write_operations"],
                test_write_methods=True,
            )
            names = [f["name"] for f in res["findings"]]
            self.assertTrue(any("alg:none" in n for n in names), f"Expected alg:none hit in {names}")
            self.assertTrue(any("BOLA / IDOR" in n for n in names), f"Expected BOLA hit in {names}")
            self.assertTrue(any("BFLA" in n for n in names), f"Expected BFLA hit in {names}")
            all_hit_urls = [str(f.get("url", "")) for f in res["findings"]]
            self.assertFalse(any("catalog/1" in u for u in all_hit_urls))

    def test_knowledge_base_priority1_mappings(self):
        ssrf = enrich_finding({"title": "Server-Side Request Forgery (Blind OAST)", "severity": "HIGH"})
        xxe = enrich_finding({"title": "XML External Entity Injection (Blind XXE)", "severity": "CRITICAL"})
        bola = enrich_finding({"title": "Broken Object Level Authorization (BOLA / IDOR)", "severity": "HIGH"})
        bfla = enrich_finding({"title": "Broken Function Level Authorization (BFLA - POST)", "severity": "MEDIUM"})
        self.assertEqual(ssrf["cwe"], "CWE-918")
        self.assertEqual(xxe["cwe"], "CWE-611")
        self.assertEqual(bola["cwe"], "CWE-639")
        self.assertEqual(bfla["cwe"], "CWE-285")


if __name__ == "__main__":
    unittest.main()
