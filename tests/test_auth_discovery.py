"""Offline tests for authenticated deep crawl + aggressive discovery.

A local fake app (two accounts, login redirect, one-shot session expiry,
JS bundle + lazy chunk + SourceMap, out-of-scope and logout traps) verifies
``core.discovery`` end to end without any external network.
"""

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from core.discovery import (
    DiscoveryCollector,
    discovery_from_graphql,
    discovery_from_openapi,
    discovery_from_traffic_bundle,
    extract_sourcemap_discovery,
    extract_text_routes,
    fetch_js_discovery,
    merge_discovery_results,
    run_authenticated_crawl,
    score_discovery_vector,
    session_expired_signal,
)
from core.http_client import PersistentSession
from core.scope import ScopePolicy
from core.traffic_import import parse_burp_xml_data, parse_har_data
from modules.param_miner import rank_candidate_params

APP_JS = """
fetch(`/api/users/${userId}/orders?tenantId=${tenantId}`);
axios.post("/api/admin/export", {fileId: 1, format: "csv"});
import("./chunk-admin.js");
fetch("https://evil.example/api/secret?token=abc");
//# sourceMappingURL=app.js.map
"""
CHUNK_JS = 'const u = "/api/internal/audit?accountId=" + accountId; fetch(u);'
SOURCE_MAP = json.dumps({
    "version": 3,
    "sources": ["webpack:///./src/pages/admin/users/[id].tsx"],
    "sourcesContent": ["fetch(`/api/billing/invoices/${invoiceId}`);"],
    "mappings": "AAAA",
})


class _FakeApp(BaseHTTPRequestHandler):
    counts = {}
    lock = threading.Lock()
    flaked = False
    login_versions = {}

    @classmethod
    def bump(cls, key):
        with cls.lock:
            cls.counts[key] = cls.counts.get(key, 0) + 1
            return cls.counts[key]

    @classmethod
    def count(cls, key):
        with cls.lock:
            return cls.counts.get(key, 0)

    def log_message(self, *args):
        pass

    def _send(self, status, body, content_type="text/html", headers=None):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for key, val in (headers or {}).items():
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(raw)

    def _user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            name, _, val = part.strip().partition("=")
            if name == "session" and val.startswith(("primary-", "secondary-")):
                return val.split("-", 1)[0], val
        return None, ""

    def _require_auth(self, path):
        user, cookie_val = self._user()
        if user:
            return user, cookie_val
        if path.startswith("/api/"):
            self._send(401, json.dumps({"error": "unauthorized"}),
                       "application/json")
        else:
            self._send(302, "", headers={"Location": "/login"})
        return None, ""

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        if path == "/login":
            try:
                payload = json.loads(raw.decode("utf-8") or "{}")
            except Exception:
                payload = {}
            user = str(payload.get("username") or "")
            if user not in ("primary", "secondary"):
                self._send(401, json.dumps({"error": "bad credentials"}),
                           "application/json")
                return
            with self.lock:
                version = self.login_versions.get(user, 0) + 1
                self.login_versions[user] = version
            self.bump("login:" + user)
            self._send(200, json.dumps({"ok": True}), "application/json",
                       headers={"Set-Cookie": "session=%s-v%d; Path=/"
                                % (user, version)})
            return
        self._send(404, "not found")

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        self.bump("GET " + path)
        if path == "/login":
            self._send(200, '<form action="/login" method="POST">'
                            '<input name="username">'
                            '<input name="password" type="password"></form>')
            return
        if path == "/public":
            self._send(200, '<html><body>public <a href="/">home</a></body></html>')
            return
        if path == "/logout":
            self.bump("logout-hit")
            self._send(200, "logged out")
            return
        if path == "/static/app.js":
            self._send(200, APP_JS, "application/javascript")
            return
        if path == "/static/chunk-admin.js":
            self._send(200, CHUNK_JS, "application/javascript")
            return
        if path == "/static/app.js.map":
            self._send(200, SOURCE_MAP, "application/json")
            return

        user, cookie_val = self._require_auth(path)
        if not user:
            return
        own_id = 101 if user == "primary" else 202
        own_order = 5001 if user == "primary" else 6001

        if path == "/private/flaky":
            with self.lock:
                should_flake = (cookie_val == "primary-v1"
                                and not _FakeApp.flaked)
                if should_flake:
                    _FakeApp.flaked = True
            if should_flake:
                self._send(302, "", headers={"Location": "/login"})
                return
            self._send(200, '<html><body>flaky ok <a href="/account">a</a></body></html>')
            return
        if path == "/":
            self._send(200, """<html><body>
                <a href="/account">account</a>
                <a href="/api/orders">orders</a>
                <a href="/admin/users/7">admin user</a>
                <a href="/public">public</a>
                <a href="/logout">logout</a>
                <a href="https://evil.example/api/secret">evil</a>
                <script src="/static/app.js"></script>
                <form action="/api/profile/update" method="POST">
                  <input type="hidden" name="userId" value="%d">
                  <input name="displayName" value="x">
                </form></body></html>""" % own_id)
            return
        if path == "/account":
            self._send(200, """<html><body>
                <a href="/api/orders/%d?expand=items">my order</a>
                <a href="/api/billing/invoices/9001">invoice</a>
                </body></html>""" % own_order)
            return
        if path == "/api/orders":
            orders = [{"id": own_order, "userId": own_id},
                      {"id": own_order + 1, "userId": own_id}]
            self._send(200, json.dumps(orders), "application/json")
            return
        if path.startswith("/api/orders/"):
            oid = path.rsplit("/", 1)[-1]
            self._send(200, json.dumps({"id": int(oid), "ownerId": own_id}),
                       "application/json")
            return
        if path == "/admin/users/7":
            self._send(200, json.dumps({"id": 7, "role": "admin"}),
                       "application/json")
            return
        if path == "/api/billing/invoices/9001":
            self._send(200, json.dumps({"id": 9001, "accountId": own_id}),
                       "application/json")
            return
        self._send(404, "not found")


def _profile(user):
    return {
        "type": "json_login",
        "login_url": "/login",
        "payload": {"username": user, "password": "test-only"},
        "seed_urls": ["/account"],
    }


class AuthDiscoveryServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeApp)
        cls.port = cls.server.server_address[1]
        cls.base = "http://127.0.0.1:%d/" % cls.port
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def test_authenticated_crawl_two_accounts(self):
        result = run_authenticated_crawl(
            self.base,
            primary_profile=_profile("primary"),
            secondary_profile=_profile("secondary"),
            seed_urls=["/private/flaky", "/public"],
            max_pages_per_account=25,
            max_depth=3,
            max_scripts=10,
            timeout=5.0,
        )
        self.assertTrue(result["enabled"])
        primary = result["accounts"]["primary"]
        secondary = result["accounts"]["secondary"]
        self.assertTrue(primary["authenticated"])
        self.assertTrue(secondary["authenticated"])
        self.assertGreater(primary["pages_visited"], 3)

        # One-shot expiry: exactly one refresh + re-login, no loop, recovered.
        self.assertEqual(primary["refresh_attempts"], 1)
        self.assertEqual(primary["refresh_succeeded"], 1)
        self.assertFalse(primary["session_expired"])
        self.assertEqual(_FakeApp.count("login:primary"), 2)
        self.assertTrue(any("/private/flaky" in ep
                            for ep in result["endpoints"]))

        # Auth-only marking confirmed by unauthenticated differential.
        auth_only_urls = [e["url"] for e in result["auth_only_endpoints"]]
        self.assertTrue(any(u.endswith("/api/orders") for u in auth_only_urls))
        self.assertTrue(any(u.endswith("/account") for u in auth_only_urls))
        public_records = [e for e in result["endpoint_records"]
                          if e["url"].endswith("/public")]
        self.assertTrue(public_records)
        self.assertFalse(any(e["auth_only"] for e in public_records))

        # Primary-owned object IDs / URLs for Module 12 BOLA.
        primary_values = {o["value"] for o in result["primary_object_ids"]}
        self.assertIn("5001", primary_values)
        self.assertIn("101", primary_values)
        self.assertTrue(any(u.endswith("/api/orders/5001")
                            for u in result["primary_object_urls"]))

        # Forms + JS/chunk/sourcemap vectors harvested behind login.
        self.assertTrue(any(f["action"].endswith("/api/profile/update")
                            for f in result["forms"]))
        vector_params = {(v["param"], v["kind"]) for v in result["api_vectors"]}
        self.assertIn(("userId", "form"), vector_params)
        self.assertIn(("fileId", "json"), vector_params)
        self.assertIn(("accountId", "query"), vector_params)   # lazy chunk
        self.assertIn(("invoiceId", "path"), vector_params)    # sourcemap
        stats = result["discovery_stats"]["by_source"]
        for source in ("auth-crawl", "js", "sourcemap"):
            self.assertIn(source, stats, source)

        # Traps: out-of-scope never kept/fetched, logout never fetched.
        self.assertFalse(any("evil.example" in ep
                             for ep in result["endpoints"]))
        self.assertTrue(any("evil.example" in r["url"]
                            for r in result["rejected_out_of_scope"]))
        self.assertEqual(_FakeApp.count("logout-hit"), 0)
        self.assertTrue(any(u.endswith("/logout")
                            for u in primary["skipped_destructive"]))

    def test_expired_session_does_not_loop(self):
        before = _FakeApp.count("GET /account")
        result = run_authenticated_crawl(
            self.base,
            primary_headers={"Cookie": "session=bad-value"},
            seed_urls=["/account"],
            max_pages_per_account=10,
            timeout=5.0,
        )
        account = result["accounts"]["primary"]
        self.assertTrue(account["session_expired"])
        self.assertEqual(account["refresh_attempts"], 0)
        self.assertEqual(_FakeApp.count("GET /account") - before, 1)
        self.assertTrue(any("expired" in note
                            for note in result["coverage_notes"]))

    def test_no_auth_coverage_note(self):
        result = run_authenticated_crawl(self.base)
        self.assertFalse(result["enabled"])
        self.assertEqual(result["accounts"], {})
        self.assertTrue(any("no auth profile" in note
                            for note in result["coverage_notes"]))

    def test_fetch_js_discovery_bounded(self):
        with PersistentSession(timeout=5.0) as session:
            result = fetch_js_discovery(
                session, [self.base + "static/app.js",
                          "https://evil.example/x.js"],
                self.base, target_domain="127.0.0.1",
                max_scripts=5, max_chunks=5)
        self.assertEqual(len(result["scripts_fetched"]), 1)
        self.assertEqual(len(result["chunks_fetched"]), 1)
        self.assertEqual(len(result["sourcemaps"]), 1)
        params = set(result["parameters"])
        self.assertTrue({"userId", "fileId", "accountId", "invoiceId"} <= params)
        self.assertFalse(any("evil.example" in ep
                             for ep in result["endpoints"]))


class DiscoveryMergeTest(unittest.TestCase):
    BASE = "http://127.0.0.1:9/"

    def test_merge_all_sources_dedupe_scoring_stats(self):
        js_vectors = extract_text_routes(
            "fetch(`/api/users/${id}`);"
            "axios.post('/api/admin/export', {fileId: 1});"
            "fetch('/search?q=' + q);"
            "fetch('https://evil.example/api/users/1');",
            self.BASE, target_domain="127.0.0.1", source="js")
        sourcemap = extract_sourcemap_discovery(
            {"sources": ["webpack:///./src/pages/admin/users/[id].tsx"],
             "sourcesContent": ["fetch(`/api/users/${id}`);"],
             "mappings": "AAAA"},
            self.BASE, target_domain="127.0.0.1")
        openapi = discovery_from_openapi({
            "openapi": "3.0.0",
            "security": [{"bearerAuth": []}],
            "paths": {"/api/users/{id}": {"get": {"parameters": [
                {"name": "expand", "in": "query"}]}}},
        }, self.BASE)
        graphql = discovery_from_graphql({
            "queryType": {"name": "Query", "fields": [
                {"name": "user", "args": [
                    {"name": "id", "type": {"kind": "NON_NULL", "ofType":
                                            {"kind": "SCALAR", "name": "ID"}}}]}]},
            "mutationType": {"name": "Mutation", "fields": [
                {"name": "updateUser", "args": [
                    {"name": "input", "type": {"kind": "INPUT_OBJECT",
                                               "name": "UpdateInput"}}]}]},
            "types": [{"name": "UpdateInput", "kind": "INPUT_OBJECT",
                       "inputFields": [{"name": "role", "type":
                                        {"kind": "SCALAR", "name": "String"}}]}],
        }, self.BASE + "graphql")
        har_bundle = parse_har_data(json.dumps({"log": {"entries": [{
            "request": {"method": "GET",
                        "url": self.BASE + "api/users/123?expand=items",
                        "headers": []},
            "response": {"content": {"text": json.dumps(
                {"id": 123, "tenantId": 5})}},
        }, {
            "request": {"method": "GET",
                        "url": "https://evil.example/api/users/1",
                        "headers": []},
        }]}}))
        burp_bundle = parse_burp_xml_data(
            "<items><item><url>%sapi/users/123</url><method>GET</method>"
            "<request base64=\"false\">GET /api/users/123 HTTP/1.1\r\n"
            "Host: x\r\n\r\n</request></item></items>" % self.BASE)

        merged = merge_discovery_results(
            [{"vectors": js_vectors}, sourcemap, openapi, graphql,
             discovery_from_traffic_bundle(har_bundle, base_url=self.BASE),
             discovery_from_traffic_bundle(burp_bundle, base_url=self.BASE)],
            base_url=self.BASE, target_domain="127.0.0.1")

        # Same route+param from five sources collapses to one vector.
        user_id_vectors = [
            v for v in merged["vectors"]
            if v["method"] == "GET" and v["param"] == "id"
            and v["kind"] == "path"
            and v["url_template"].endswith("/api/users/{id}")]
        self.assertEqual(len(user_id_vectors), 1)
        self.assertTrue(
            {"js", "sourcemap", "openapi", "har", "burp"}
            <= set(user_id_vectors[0]["sources"]))
        self.assertTrue(user_id_vectors[0]["auth_only"])  # OpenAPI security

        stats = merged["discovery_stats"]["by_source"]
        for source in ("js", "sourcemap", "openapi", "graphql", "har", "burp"):
            self.assertIn(source, stats, source)
        self.assertFalse(any("evil.example" in ep
                             for ep in merged["endpoints"]))
        self.assertTrue(merged["rejected_out_of_scope"])

        # Scoring: admin/file input outranks a generic search parameter.
        by_param = {}
        for vec in merged["vectors"]:
            by_param.setdefault(vec["param"], vec["score"])
        self.assertGreater(by_param["fileId"], by_param["q"])
        self.assertIn("role", merged["parameters"])  # GraphQL input field
        self.assertTrue(any(o["value"] == "123"
                            for o in merged["object_ids"]))

    def test_scope_policy_trap_rejected(self):
        collector = DiscoveryCollector(
            self.BASE, target_domain="127.0.0.1",
            scope_policy=ScopePolicy(out_of_scope_rules=["/admin/*"]))
        self.assertIsNone(collector.add_url(self.BASE + "admin/users/7",
                                            source="crawl"))
        self.assertIsNotNone(collector.add_url(self.BASE + "api/orders",
                                               source="crawl"))
        out = collector.finalize()
        self.assertEqual(out["discovery_stats"]["rejected_out_of_scope"], 1)
        self.assertFalse(any("/admin/" in ep for ep in out["endpoints"]))

    def test_session_expired_signal(self):
        self.assertEqual(session_expired_signal(
            {"status": 401, "headers_lower": {}, "body": ""},
            self.BASE + "api/orders"), "http-401")
        self.assertEqual(session_expired_signal(
            {"status": 302, "headers_lower": {"location": "/login"},
             "body": ""}, self.BASE + "account"), "redirect-to-login")
        # Bare 403 is authorisation, not expiry.
        self.assertEqual(session_expired_signal(
            {"status": 403, "headers_lower": {}, "body": "forbidden"},
            self.BASE + "admin"), "")

    def test_scoring_and_param_ranking(self):
        high, _ = score_discovery_vector(
            "POST", self.BASE + "api/admin/export", "fileId", "json",
            auth_only=True, owner="primary", source="auth-crawl")
        low, _ = score_discovery_vector(
            "GET", self.BASE + "search", "q", "query", source="crawl")
        self.assertGreater(high, low)
        ranked = rank_candidate_params(priority_params=["tenantId"],
                                       target_url=self.BASE)
        self.assertEqual(ranked[0]["param"], "tenantId")
        self.assertTrue(any(r["param"] == "cmd" for r in ranked[:10]))


if __name__ == "__main__":
    unittest.main()
