"""Offline unit & integration tests for v5.8.0:

- GraphQL field-argument-aware introspection & AuthZ probing (+ __typename & per-user identity FP suppression)
- Multi-step auth login macros (`type: "multi_step"`) with {{var}} extraction, interpolation & 401 refresh
- Isolated Session Fixation (CWE-384) & Post-Logout Session/Token Replay (CWE-613) verification
- Web UI `csrf_verify` & `session_replay` payload validation + checkbox wiring
- Real-world accuracy tuning (template-literal JS routes, swagger-ui-init.js, public metadata FP suppression,
  open directory listing CWE-548, cookieless SameSite check) & realworld_benchmark offline suites
"""

import base64
import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from benchmarks.realworld_benchmark import run_realworld_benchmark
from core.auth import authenticate_session
from core.http_client import PersistentSession
from core.knowledge import enrich_finding
from core.reporter import Reporter
from modules.api_audit import _parse_spec_document, audit_graphql_endpoint
from modules.auth_audit import audit_csrf, audit_graphql_authz, audit_session_replay
from modules.crawler import extract_js_routes
from webui.server import parse_scan_request


def _synth_jwt(sub: str, exp_offset: int = 3600) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    pld = base64.urlsafe_b64encode(json.dumps({"sub": sub, "exp": int(time.time()) + exp_offset}).encode()).decode().rstrip("=")
    return f"{hdr}.{pld}.sig_{sub}_12345"


_RICH_GQL_SCHEMA = {
    "data": {
        "__schema": {
            "queryType": {
                "name": "Query",
                "fields": [
                    {
                        "name": "me",
                        "args": [],
                        "type": {"kind": "OBJECT", "name": "User", "ofType": None},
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
                        "type": {"kind": "OBJECT", "name": "User", "ofType": None},
                    },
                    {
                        "name": "onlyType",
                        "args": [],
                        "type": {"kind": "OBJECT", "name": "Meta", "ofType": None},
                    },
                ],
            },
            "mutationType": {"name": "Mutation", "fields": [{"name": "deleteUser"}]},
            "types": [
                {
                    "name": "User",
                    "kind": "OBJECT",
                    "enumValues": None,
                    "inputFields": None,
                    "fields": [
                        {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "Int", "ofType": None}},
                        {"name": "email", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                        {"name": "role", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                    ],
                },
                {
                    "name": "Meta",
                    "kind": "OBJECT",
                    "enumValues": None,
                    "inputFields": None,
                    "fields": [],
                },
            ],
        }
    }
}


class V58MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    _lock = threading.Lock()
    _seq = 0
    _csrf_map = {}
    _step1_authed = set()
    _valid_tokens = set()
    _revoked_tokens = set()
    _expire_once_done = False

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

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(min(length, 32768)).decode("utf-8", "replace") if length else ""

    def _cookie(self, name):
        for chunk in self.headers.get("Cookie", "").split(";"):
            if "=" in chunk:
                k, v = chunk.split("=", 1)
                if k.strip() == name:
                    return v.strip()
        return ""

    def _bearer(self):
        auth = self.headers.get("Authorization", "")
        return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        J = {"Content-Type": "application/json"}
        H = {"Content-Type": "text/html"}

        if path == "/cookie-home":
            sid = self._cookie("SESSIONID")
            hdrs = dict(H)
            if not sid:
                hdrs["Set-Cookie"] = "SESSIONID=fresh_sid_12345; Path=/; HttpOnly"
            self._send(200, "<html><body>home</body></html>", hdrs)
            return

        if path in ("/login-fixation", "/login-rotated"):
            sid = self._cookie("SESSIONID")
            hdrs = dict(H)
            if not sid:
                with type(self)._lock:
                    type(self)._seq += 1
                    sid = f"preauth_{type(self)._seq:04d}_xyz"
                hdrs["Set-Cookie"] = f"SESSIONID={sid}; Path=/; HttpOnly"
            tok = f"csrf_{sid[-6:]}"
            type(self)._csrf_map[sid] = tok
            self._send(200, f"<form><input type='hidden' name='csrf_token' value='{tok}'></form>", hdrs)
            return

        if path == "/api/me":
            tok = self._bearer()
            if tok and tok in type(self)._valid_tokens and tok not in type(self)._revoked_tokens:
                self._send(200, json.dumps({"user": "alice", "role": "member", "secret_note": "private"}), J)
            else:
                self._send(401, json.dumps({"error": "unauthorized"}), J)
            return

        if path == "/api/expire-once":
            tok = self._bearer()
            if not type(self)._expire_once_done:
                type(self)._expire_once_done = True
                self._send(401, json.dumps({"error": "expired"}), J)
                return
            if tok and tok in type(self)._valid_tokens:
                self._send(200, json.dumps({"ok": True, "reauthed": True}), J)
            else:
                self._send(401, json.dumps({"error": "unauthorized"}), J)
            return

        self._send(404, "not found")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        raw = self._read_body()
        J = {"Content-Type": "application/json"}
        tok = self._bearer()

        # Rich GraphQL endpoint with isolated `me`, vulnerable `user(id: Int!)`, and __typename-only `onlyType`
        if path == "/graphql":
            if "__schema" in raw:
                self._send(200, json.dumps(_RICH_GQL_SCHEMA), J)
                return
            if "__ws_nonexistent_field_probe" in raw:
                self._send(200, json.dumps({"errors": [{"message": "Unknown field"}]}), J)
                return
            if raw.lstrip().startswith("["):
                self._send(200, json.dumps([{"data": {"__typename": "Query"}}]), J)
                return
            q_str = json.loads(raw or "{}").get("query", "")
            if tok not in ("tokA", "tokB"):
                self._send(401, json.dumps({"errors": [{"message": "Unauthorized"}]}), J)
                return
            if "onlyType" in q_str:
                self._send(200, json.dumps({"data": {"onlyType": {"__typename": "Meta"}}}), J)
                return
            if "user(id: 501)" in q_str:
                self._send(200, json.dumps({"data": {"user": {"id": 501, "email": "alice@test.local", "role": "admin"}}}), J)
                return
            if "me" in q_str:
                prof = {"id": 501, "email": "alice@test.local", "role": "admin"} if tok == "tokA" else {"id": 502, "email": "bob@test.local", "role": "user"}
                self._send(200, json.dumps({"data": {"me": prof}}), J)
                return
            self._send(200, json.dumps({"data": {}}), J)
            return

        # Minimal GraphQL server rejecting rich introspection (`inputFields`) but supporting compact introspection + arg error hint
        if path == "/graphql-compact":
            if "inputFields" in raw:
                self._send(400, json.dumps({"errors": [{"message": "Introspection query too deep"}]}), J)
                return
            if "__schema" in raw:
                compact = {"data": {"__schema": {"queryType": {"name": "Query", "fields": [{"name": "account"}]}, "types": [{"name": "Query"}]}}}
                self._send(200, json.dumps(compact), J)
                return
            if raw.lstrip().startswith("["):
                self._send(400, json.dumps({"errors": [{"message": "Batching disabled"}]}), J)
                return
            q_str = json.loads(raw or "{}").get("query", "")
            if tok not in ("tokA", "tokB"):
                self._send(401, json.dumps({"errors": [{"message": "Unauthorized"}]}), J)
                return
            if "account(" not in q_str:
                self._send(200, json.dumps({"errors": [{"message": 'Field "account" argument "id" of type "Int!" is required.'}]}), J)
                return
            self._send(200, json.dumps({"data": {"account": {"id": 77, "owner": "alice"}}}), J)
            return

        # Multi-step login step 2: verifies CSRF, sets fixation or rotated cookie
        if path in ("/login-fixation", "/login-rotated"):
            sid = self._cookie("SESSIONID")
            form = parse_qs(raw)
            ctok = (form.get("csrf_token") or [""])[0]
            if (form.get("user") or [""])[0] == "alice" and sid and type(self)._csrf_map.get(sid) == ctok:
                hdrs = dict(J)
                if path == "/login-rotated":
                    with type(self)._lock:
                        type(self)._seq += 1
                        sid = f"rotated_{type(self)._seq:04d}_abc"
                    hdrs["Set-Cookie"] = f"SESSIONID={sid}; Path=/; HttpOnly; SameSite=Strict"
                type(self)._step1_authed.add(sid)
                self._send(200, json.dumps({"step1": "ok", "exchange_code": f"code_{sid}"}), hdrs)
                return
            self._send(401, json.dumps({"error": "bad login"}), J)
            return

        # Multi-step login step 3: exchange code -> JWT
        if path == "/token-exchange":
            sid = self._cookie("SESSIONID")
            body = json.loads(raw or "{}")
            if sid in type(self)._step1_authed and body.get("code") == f"code_{sid}":
                jwt_tok = _synth_jwt(f"alice_{sid}")
                type(self)._valid_tokens.add(jwt_tok)
                self._send(200, json.dumps({"data": {"access_token": jwt_tok}}), J)
                return
            self._send(401, json.dumps({"error": "bad code"}), J)
            return

        if path == "/logout-insecure":
            # Does NOT revoke bearer token -> vulnerable to post-logout replay (CWE-613)
            self._send(200, json.dumps({"logged_out": True}), J)
            return

        if path == "/logout-secure":
            if tok:
                type(self)._revoked_tokens.add(tok)
            self._send(200, json.dumps({"logged_out": True}), J)
            return

        self._send(404, "not found")


class V58Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), V58MockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _sess(self, headers=None, jar=True):
        return PersistentSession(timeout=5.0, default_headers=dict(headers or {}), use_cookie_jar=jar)

    def _multistep_profile(self, login_path="/login-fixation", logout_path="/logout-insecure"):
        return {
            "type": "multi_step",
            "steps": [
                {
                    "method": "GET",
                    "url": login_path,
                    "extract": [{"from": "csrf", "field": "csrf_token", "as": "csrf_val"}],
                },
                {
                    "method": "POST",
                    "url": login_path,
                    "content_type": "form",
                    "payload": {"user": "alice", "csrf_token": "{{csrf_val}}"},
                    "extract": [{"from": "json", "path": "exchange_code", "as": "ex_code"}],
                },
                {
                    "method": "POST",
                    "url": "/token-exchange",
                    "content_type": "json",
                    "payload": {"code": "{{ex_code}}"},
                    "extract": [{"from": "json", "path": "data.access_token", "as": "jwt"}],
                    "set_header": {"Authorization": "Bearer {{jwt}}"},
                },
            ],
            "verify_url": "/api/me",
            "verify_indicator": "alice",
            "logout_url": logout_path,
            "logout_method": "POST",
        }

    # --- 1. GraphQL argument-aware introspection & AuthZ probing ---
    def test_graphql_rich_introspection_and_arg_aware_bola_without_fp(self):
        with self._sess({"Authorization": "Bearer tokA"}) as prim, \
             self._sess({"Authorization": "Bearer tokB"}) as sec, \
             self._sess(jar=False) as unauth:
            gql_audit = audit_graphql_endpoint(prim, f"{self.base_url}/graphql")
            self.assertTrue(gql_audit["detected"])
            details = {d["name"]: d for d in gql_audit["info"]["query_details"]}
            self.assertIn("user", details)
            self.assertEqual(details["user"]["args"][0]["name"], "id")
            self.assertTrue(details["user"]["args"][0]["required"])
            self.assertIn("email", details["user"]["scalar_fields"])

            findings, tested = audit_graphql_authz(
                prim, sec, [gql_audit["info"]], unauth_session=unauth, secondary_label="secondary-role"
            )
        # Parameterized user(id: 501) harvested from Alice's `me` must be flagged as confirmed BOLA
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("GraphQL Broken Object Level Authorization", findings[0]["name"])
        self.assertIn("user(id: 501)", findings[0]["evidence"])
        self.assertEqual(findings[0]["confidence"], "confirmed")
        # Neither isolated `me` nor __typename-only `onlyType` may trigger false positives
        self.assertFalse(any("'me'" in f["evidence"] or "onlyType" in f["evidence"] for f in findings))
        self.assertGreaterEqual(len(tested), 2)

    def test_graphql_compact_fallback_and_error_inferred_argument(self):
        with self._sess({"Authorization": "Bearer tokA"}) as prim, \
             self._sess({"Authorization": "Bearer tokB"}) as sec, \
             self._sess(jar=False) as unauth:
            gql_audit = audit_graphql_endpoint(prim, f"{self.base_url}/graphql-compact")
            self.assertTrue(gql_audit["detected"])
            self.assertIn("account", gql_audit["info"]["queries"])

            findings, _ = audit_graphql_authz(
                prim, sec, [gql_audit["info"]], unauth_session=unauth,
                secondary_label="secondary-role", seed_ids=["77"],
            )
        self.assertTrue(any("account(id: 77)" in f["evidence"] for f in findings), findings)

    # --- 2. Multi-step auth macro & 401 auto-refresh ---
    def test_multistep_auth_macro_and_401_auto_refresh(self):
        V58MockHandler._expire_once_done = False
        prof = self._multistep_profile("/login-rotated", "/logout-secure")
        with self._sess() as sess:
            auth_res = authenticate_session(sess, prof, self.base_url, quiet=True)
            self.assertTrue(auth_res["authenticated"], auth_res)
            self.assertEqual(auth_res["type"], "multi_step")
            self.assertIn("Authorization", sess.default_headers)
            self.assertTrue(auth_res["tokens"])

            # Triggers 401 once -> automatic refresh re-runs multi_step macro -> succeeds with 200
            r = sess.request("GET", f"{self.base_url}/api/expire-once", follow_redirects=False)
            self.assertEqual(r["status"], 200)
            self.assertIn("reauthed", r["body"])

    # --- 3. Session Fixation (CWE-384) & Post-Logout Replay (CWE-613) ---
    def test_session_fixation_and_post_logout_replay_detected(self):
        prof = self._multistep_profile("/login-fixation", "/logout-insecure")
        findings, tested = audit_session_replay(
            prof, self.base_url, auth_enforcing_urls=[f"{self.base_url}/api/me"], timeout=5.0
        )
        names = [f["name"] for f in findings]
        self.assertTrue(any("Session Fixation" in n for n in names), names)
        self.assertTrue(any("Post-Logout" in n for n in names), names)
        self.assertGreaterEqual(len(tested), 2)

        # Verify knowledge-base CWE mappings
        fix_f = enrich_finding({"title": names[0], "severity": "HIGH", "module": "Authentication & Access Control"})
        rep_f = enrich_finding({"title": names[1], "severity": "HIGH", "module": "Authentication & Access Control"})
        cwes = {fix_f["cwe"], rep_f["cwe"]}
        self.assertEqual(cwes, {"CWE-384", "CWE-613"})

    def test_session_rotated_and_revoked_logout_produces_zero_fp(self):
        prof = self._multistep_profile("/login-rotated", "/logout-secure")
        findings, tested = audit_session_replay(
            prof, self.base_url, auth_enforcing_urls=[f"{self.base_url}/api/me"], timeout=5.0
        )
        self.assertEqual(findings, [])
        self.assertGreaterEqual(len(tested), 2)

    # --- 4. Web UI csrf_verify & session_replay wiring ---
    def test_webui_payload_validation_and_checkbox_wiring(self):
        _, _, opts = parse_scan_request({
            "target": "https://example.test",
            "modules": ["12"],
            "csrf_verify": True,
            "session_replay": True,
            "authorized": True,
        })
        self.assertTrue(opts["csrf_verify"])
        self.assertTrue(opts["session_replay"])

        with open(os.path.join(ROOT_DIR, "webui", "static", "app.js"), "r", encoding="utf-8") as fh:
            app_js = fh.read()
        for token in ("f-csrfverify", "f-sessionreplay", "csrf_verify", "session_replay", "graphql_authz_tested", "session_replay_tested"):
            self.assertIn(token, app_js)

    # --- 5. Real-world accuracy tuning & offline benchmark suites ---
    def test_realworld_tuning_js_template_swagger_init_metadata_fp_and_dir_listing(self):
        js = "class S{search(t){return this.http.get(`${this.hostServer}/rest/products/search?q=${t}`);}}"
        eps, _ = extract_js_routes(js, "http://shop.local/main.js", "shop.local")
        self.assertIn("http://shop.local/rest/products/search?q=1", eps)

        sw_init = 'var options = {"swaggerDoc": {"openapi": "3.0.0", "info": {"title": "B2B"}, "paths": {"/orders": {"post": {}}}}};'
        doc = _parse_spec_document(sw_init)
        self.assertIsInstance(doc, dict)
        self.assertEqual(doc["openapi"], "3.0.0")

        rep = Reporter("http://shop.local", timestamp_filenames=False)
        rep.add_result("Directory Fuzzer", {
            "entries": [
                {"path": "/robots.txt", "status": 200, "url": "http://shop.local/robots.txt"},
                {"path": "/.well-known/security.txt", "status": 200, "url": "http://shop.local/.well-known/security.txt"},
                {"path": "/.env", "status": 200, "url": "http://shop.local/.env"},
            ]
        })
        rep.add_result("Web Crawler", {
            "directory_listings": [{"url": "http://shop.local/ftp", "title": "listing directory /ftp"}]
        })
        findings = rep.extract_security_findings()
        titles = [f["title"] for f in findings]
        self.assertFalse(any("robots.txt" in t or "security.txt" in t for t in titles), titles)
        self.assertTrue(any("/.env" in t for t in titles), titles)
        dir_f = [f for f in findings if "Directory Listing" in f["title"]]
        self.assertEqual(len(dir_f), 1)
        self.assertEqual(dir_f[0]["cwe"], "CWE-548")

        # Cookieless SameSite observation when primary session already sends a Cookie header
        with self._sess({"Cookie": "SESSIONID=already_set_123"}) as prim:
            csrf_f, _ = audit_csrf(prim, f"{self.base_url}/cookie-home", test_active=False)
        self.assertTrue(any("SameSite" in f["name"] for f in csrf_f), csrf_f)

    def test_realworld_benchmark_offline_suites_pass_gates(self):
        res = run_realworld_benchmark(suite="all", timeout=5.0, threads=4, verbose=False)
        m = res["metrics"]
        self.assertGreaterEqual(m["precision_pct"], 95.0, res)
        self.assertGreaterEqual(m["recall_pct"], 95.0, res)
        self.assertEqual(m["trap_suppression_pct"], 100.0, res)


if __name__ == "__main__":
    unittest.main()
