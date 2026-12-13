"""Offline unit & integration tests for v5.7.0 Phase 2 (Scan-Result Quality Phase 2):

- GraphQL Access-Control Differential (read-only query replay; cross-account BOLA + unauth BAC)
- Active CSRF Verification (session-cookie SameSite hygiene + opt-in token-enforcement probe)
- REST BFLA deepening (schema-synthesized benign body + unauthenticated differential confirmation)
- Deeper DAST reflection verification (random-marker confirmation suppresses non-causal canary FPs)

All tests run fully offline against local ThreadingHTTPServer mocks (no network, no external deps).
"""

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.http_client import PersistentSession
from modules.auth_audit import (
    audit_access_control_diff,
    audit_csrf,
    audit_graphql_authz,
)
from modules.dast_scanner import XSS_CANARY, run_dast_audit


class V57MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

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

    def _bearer(self):
        auth = self.headers.get("Authorization", "")
        return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        qs = parse_qs(parsed.query)

        # Root: sets a session cookie WITHOUT a SameSite attribute (CSRF exposure)
        if path == "/":
            self._send(200, "<html><body>home</body></html>", {
                "Content-Type": "text/html",
                "Set-Cookie": "SESSIONID=sess-abc123; Path=/; HttpOnly",
            })
            return

        # DAST: genuine reflected XSS — echoes the `q` parameter raw into HTML
        if path == "/echo":
            val = qs.get("q", [""])[0]
            self._send(200, f"<html><body>results for: {val}</body></html>", {"Content-Type": "text/html"})
            return

        # DAST FP trap: static HTML containing the XSS canary literal but ignoring all input
        if path == "/coincidence":
            static = f"<html><body>archived note: {XSS_CANARY} (static)</body></html>"
            self._send(200, static, {"Content-Type": "text/html"})
            return

        self._send(404, "nope")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        body = self._read_body()
        token = self._bearer()
        J = {"Content-Type": "application/json"}

        # GraphQL cross-account: tokens A & B both receive user A's `me` data (BOLA); unauth rejected
        if path == "/graphql":
            if "me" in body:
                if token in ("tokenA", "tokenB"):
                    self._send(200, json.dumps({"data": {"me": {"id": "A", "email": "alice@example.com"}}}), J)
                else:
                    self._send(401, json.dumps({"errors": [{"message": "Unauthorized"}]}), J)
                return
            self._send(200, json.dumps({"data": {}}), J)
            return

        # GraphQL open: sensitive `me` field readable with NO auth (unauthenticated BAC)
        if path == "/graphql-open":
            if "me" in body:
                self._send(200, json.dumps({"data": {"me": {"id": "A", "email": "alice@example.com"}}}), J)
                return
            self._send(200, json.dumps({"data": {}}), J)
            return

        # CSRF active probe target: cookie-authenticated write with no origin/token verification
        if path == "/api/profile":
            self._send(200, json.dumps({"updated": True}), J)
            return

        # BFLA: write accepted for ANY authenticated role, rejected unauthenticated (confirmed BFLA)
        if path == "/api/orders":
            if token in ("tokenA", "tokenB"):
                self._send(201, json.dumps({"created": True}), J)
            else:
                self._send(401, json.dumps({"error": "unauthorized"}), J)
            return

        self._send(404, "nope")


class V57Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), V57MockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _sess(self, headers=None, jar=True):
        return PersistentSession(timeout=5.0, default_headers=dict(headers or {}), use_cookie_jar=jar)

    # ---------- Feature 1: GraphQL AuthZ differential ----------
    def test_graphql_cross_account_bola(self):
        gep = [{"url": f"{self.base_url}/graphql", "queries": ["me"]}]
        with self._sess({"Authorization": "Bearer tokenA"}) as prim, \
             self._sess({"Authorization": "Bearer tokenB"}) as sec, \
             self._sess(jar=False) as unauth:
            findings, tested = audit_graphql_authz(
                prim, sec, gep, unauth_session=unauth, secondary_label="secondary-role"
            )
        names = [f["name"] for f in findings]
        self.assertTrue(any("GraphQL Broken Object Level Authorization" in n for n in names), names)
        self.assertTrue(all(f["confidence"] == "confirmed" for f in findings))
        self.assertGreaterEqual(len(tested), 1)

    def test_graphql_unauthenticated_sensitive_read(self):
        gep = [{"url": f"{self.base_url}/graphql-open", "queries": ["me"]}]
        with self._sess({"Authorization": "Bearer tokenA"}) as prim, self._sess(jar=False) as unauth:
            findings, _ = audit_graphql_authz(prim, unauth, gep, secondary_label="unauthenticated")
        self.assertTrue(any("GraphQL Broken Access Control" in f["name"] for f in findings), findings)

    def test_graphql_no_fp_when_field_enforces_auth(self):
        # Secondary & unauth carry no bearer -> resolver returns 401 -> nothing should be flagged.
        gep = [{"url": f"{self.base_url}/graphql", "queries": ["me"]}]
        with self._sess({"Authorization": "Bearer tokenA"}) as prim, \
             self._sess(jar=False) as sec, \
             self._sess(jar=False) as unauth:
            findings, _ = audit_graphql_authz(
                prim, sec, gep, unauth_session=unauth, secondary_label="secondary-role"
            )
        self.assertEqual(findings, [])

    # ---------- Feature 2: Active CSRF verification ----------
    def test_csrf_samesite_cookie_hygiene(self):
        with self._sess() as prim:
            findings, _ = audit_csrf(prim, f"{self.base_url}/", test_active=False)
        self.assertTrue(any("SameSite" in f["name"] for f in findings), findings)
        self.assertTrue(any(f["severity"] == "MEDIUM" for f in findings))

    def test_csrf_active_missing_enforcement_probe(self):
        wops = [{"method": "POST", "url": f"{self.base_url}/api/profile",
                 "raw_path": "/api/profile", "sample_body": {"name": "x"}}]
        with self._sess({"Cookie": "SESSIONID=sess-abc123"}) as prim:
            findings, tested = audit_csrf(prim, f"{self.base_url}/", write_operations=wops, test_active=True)
        self.assertTrue(any("Missing Anti-CSRF Enforcement" in f["name"] for f in findings), findings)
        self.assertGreaterEqual(len(tested), 1)

    def test_csrf_active_skipped_when_not_opted_in(self):
        wops = [{"method": "POST", "url": f"{self.base_url}/api/profile",
                 "raw_path": "/api/profile", "sample_body": {"name": "x"}}]
        with self._sess({"Cookie": "SESSIONID=sess-abc123"}) as prim:
            findings, tested = audit_csrf(prim, f"{self.base_url}/", write_operations=wops, test_active=False)
        self.assertFalse(any("Missing Anti-CSRF Enforcement" in f["name"] for f in findings))
        self.assertEqual(tested, [])

    # ---------- Feature 3: REST BFLA deepening ----------
    def test_bfla_confirmed_via_unauth_differential(self):
        wops = [{"method": "POST", "url": f"{self.base_url}/api/orders",
                 "raw_path": "/api/orders", "sample_body": {"item": "widget", "qty": 1}}]
        with self._sess({"Authorization": "Bearer tokenA"}) as prim, \
             self._sess({"Authorization": "Bearer tokenB"}) as sec, \
             self._sess(jar=False) as unauth:
            findings, tested, _ = audit_access_control_diff(
                prim, sec, self.base_url, candidate_urls=[], secondary_label="secondary-role",
                write_operations=wops, test_write_methods=True, unauth_session=unauth,
            )
        bfla = [f for f in findings if "BFLA" in f["name"]]
        self.assertTrue(bfla, findings)
        self.assertEqual(bfla[0]["confidence"], "confirmed")  # unauth rejected -> confirmed
        self.assertTrue(any(t["method"] == "POST" for t in tested))

    # ---------- Feature 4: Deeper DAST reflection verification ----------
    def test_dast_reflection_confirmed_and_coincidence_suppressed(self):
        vectors = [
            {"method": "GET", "url": f"{self.base_url}/echo", "param": "q", "content_type": "form"},
            {"method": "GET", "url": f"{self.base_url}/coincidence", "param": "q", "content_type": "form"},
        ]
        res = run_dast_audit(self.base_url, api_vectors=vectors, enable_blind=False)
        xss = [f for f in res["findings"] if f["type"] == "Reflected Cross-Site Scripting (XSS)"]
        hit_urls = " ".join(str(f.get("url", "")) for f in xss)
        # Genuine reflection on /echo must be flagged, with causal confirmation
        self.assertIn("/echo", hit_urls, res["findings"])
        self.assertTrue(xss and all(f.get("confidence") == "confirmed" for f in xss))
        # Non-causal canary coincidence on /coincidence must be suppressed (no false positive)
        self.assertNotIn("/coincidence", hit_urls)


if __name__ == "__main__":
    unittest.main()
