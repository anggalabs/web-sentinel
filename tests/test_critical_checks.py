"""Offline tests for modules.critical_checks.

One local ThreadingHTTPServer impersonates vulnerable, safe, and trap
variants of every checker class.  Assertions cover positive detection,
honest confidence (tentative/firm where proof would be unsafe), and the
safety boundaries themselves via the fake server's request log:

* password-reset checks send GET only and never submit a reset;
* GraphQL sensitive mutations are never executed;
* cache probes always carry a unique cache-buster and the verification
  request carries no poison header;
* JWT weak-secret verification is offline and the secret is masked;
* race/cache findings are never ``confirmed`` without safe proof.

No token-shaped literals are used; JWTs are built dynamically at runtime.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.http_client import PersistentSession
from modules.critical_checks import (
    CHECKS,
    check_cache_poisoning,
    check_graphql_mutation_authz,
    check_jwt_weak_secret,
    check_oauth_flow,
    check_password_reset_poisoning,
    check_race_condition,
    check_second_order_injection,
    check_websocket_authz,
    run_critical_checks,
)

AUTH_HEADERS = {"Authorization": "Bearer ws-test-auth", "Cookie": "session=ws-session-value"}
_GQL_MUTATIONS = {
    "/graphql-vuln": [("ping", "String"), ("deleteUser", "Boolean"),
                      ("transferFunds", "Boolean")],
    "/graphql-safe": [("ping", "String"), ("deleteUser", "Boolean")],
    "/graphql-tentative": [("ping", "String"), ("deleteUser", "Boolean")],
    "/graphql-public": [("ping", "String")],
}


def _gql_schema(mutations):
    fields = []
    for name, ret in mutations:
        args = []
        if name == "ping":
            args = [{"name": "message",
                     "type": {"kind": "SCALAR", "name": "String", "ofType": None}}]
        fields.append({"name": name, "args": args,
                       "type": {"kind": "SCALAR", "name": ret, "ofType": None}})
    return {"data": {"__schema": {
        "queryType": {"name": "Query", "fields": [{"name": "me"}]},
        "mutationType": {"name": "Mutation", "fields": fields},
    }}}


class CriticalMockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    lock = threading.Lock()
    log = []                # (method, path, query, headers-lower, body)
    race_counts = {}
    cache_store = {}
    gql_executed = []
    gql_sensitive_executed = False
    stored = {}
    ws_log = []

    @classmethod
    def reset(cls):
        with cls.lock:
            cls.log = []
            cls.race_counts = {"vuln": 0, "safe": 0}
            cls.cache_store = {}
            cls.gql_executed = []
            cls.gql_sensitive_executed = False
            cls.stored = {}
            cls.ws_log = []

    def log_message(self, fmt, *args):
        return

    def _record(self, body=""):
        headers = {k.lower(): v for k, v in self.headers.items()}
        parsed = urlparse(self.path)
        with self.lock:
            self.log.append((self.command, parsed.path, parsed.query, headers, body))

    def _send(self, status, body="", headers=None):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        for key, val in (headers or {}).items():
            self.send_header(key, val)
        self.end_headers()
        if raw and self.command != "HEAD":
            self.wfile.write(raw)

    def _send_json(self, status, obj, headers=None):
        hdrs = {"Content-Type": "application/json"}
        hdrs.update(headers or {})
        self._send(status, json.dumps(obj), hdrs)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    # -- WebSocket impersonation -------------------------------------------
    def _ws_send_frame(self, opcode, payload):
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        length = len(payload)
        if length < 126:
            header = bytes([0x80 | opcode, length])
        elif length < 65536:
            header = bytes([0x80 | opcode, 126]) + length.to_bytes(2, "big")
        else:
            header = bytes([0x80 | opcode, 127]) + length.to_bytes(8, "big")
        self.wfile.write(header + payload)
        self.wfile.flush()

    def _ws_read_frame(self):
        head = self.rfile.read(2)
        if len(head) < 2:
            return None, b""
        opcode = head[0] & 0x0F
        masked = bool(head[1] & 0x80)
        length = head[1] & 0x7F
        if length == 126:
            length = int.from_bytes(self.rfile.read(2), "big")
        elif length == 127:
            length = int.from_bytes(self.rfile.read(8), "big")
        mask = self.rfile.read(4) if masked else b""
        payload = self.rfile.read(length) if length else b""
        if masked:
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        return opcode, payload

    def _handle_websocket(self, path):
        origin = self.headers.get("Origin", "")
        has_auth = bool(self.headers.get("Authorization"))
        has_cookie = bool(self.headers.get("Cookie"))
        with self.lock:
            self.ws_log.append((path, origin, has_auth, has_cookie))
        if path == "/ws/safe":
            host = self.headers.get("Host", "")
            origin_ok = (not origin) or urlparse(origin).netloc == host
            if not has_auth:
                self._send(401, "unauthorized")
                return
            if not origin_ok:
                self._send(403, "bad origin")
                return
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
        ).decode("ascii")
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        self.connection.settimeout(3)
        try:
            if path == "/ws/private":
                self._ws_send_frame(0x1, json.dumps(
                    {"type": "welcome", "userId": 1, "email": "a@example.test"}))
            while True:
                opcode, payload = self._ws_read_frame()
                if opcode is None or opcode == 0x8:
                    break
                if opcode == 0x9:
                    self._ws_send_frame(0xA, payload)
                elif opcode == 0x1:
                    self._ws_send_frame(0x1, payload)
        except Exception:
            pass

    # -- HTTP routes ---------------------------------------------------------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        query = parse_qs(parsed.query)
        self._record()
        xfh = self.headers.get("X-Forwarded-Host", "")
        host = self.headers.get("Host", "")

        if self.headers.get("Upgrade", "").lower() == "websocket":
            self._handle_websocket(path)
            return
        if path == "/cache-vuln":
            cache_key = self.path
            with self.lock:
                stored = self.cache_store.get(cache_key)
            if stored is not None:
                self._send(200, stored, {"Content-Type": "text/html",
                                         "Cache-Control": "public, max-age=60",
                                         "X-Cache": "HIT"})
                return
            body = '<html><a href="https://%s/asset">asset</a></html>' % (xfh or host)
            with self.lock:
                self.cache_store[cache_key] = body
            self._send(200, body, {"Content-Type": "text/html",
                                   "Cache-Control": "public, max-age=60",
                                   "X-Cache": "MISS"})
            return
        if path == "/cache-safe":
            body = '<html><a href="https://%s/asset">asset</a></html>' % (xfh or host)
            self._send(200, body, {"Content-Type": "text/html",
                                   "Vary": "X-Forwarded-Host",
                                   "Cache-Control": "public, max-age=60"})
            return
        if path == "/cache-reflect":
            body = '<html><a href="https://%s/asset">asset</a></html>' % (xfh or host)
            self._send(200, body, {"Content-Type": "text/html"})
            return
        if path == "/cache-plain":
            self._send(200, "hello host is %s" % (xfh or host),
                       {"Content-Type": "text/html"})
            return
        if path == "/forgot-vuln":
            body = ('<form method="post" action="https://%s/reset/confirm">'
                    '<input name="email"></form>' % (xfh or host))
            self._send(200, body, {"Content-Type": "text/html"})
            return
        if path == "/forgot-host":
            body = ('<form method="post" action="https://%s/reset/confirm">'
                    '<input name="email"></form>' % host)
            self._send(200, body, {"Content-Type": "text/html"})
            return
        if path == "/forgot-safe":
            body = ('<p>host: %s</p><form method="post" action="/reset/confirm">'
                    '<input name="email"></form>' % (xfh or host))
            self._send(200, body, {"Content-Type": "text/html"})
            return
        if path == "/oauth/authorize-vuln":
            redirect_uri = (query.get("redirect_uri") or [""])[0]
            response_type = (query.get("response_type") or ["code"])[0]
            state = (query.get("state") or [""])[0]
            if response_type == "token":
                location = "%s#access_token=%s&state=%s" % (
                    redirect_uri, "ws" + "-test-token", state)
            else:
                location = "%s?code=%s&state=%s" % (
                    redirect_uri, "ws" + "-test-code", state)
            self._send(302, "", {"Location": location})
            return
        if path == "/oauth/authorize-safe":
            redirect_uri = (query.get("redirect_uri") or [""])[0]
            response_type = (query.get("response_type") or ["code"])[0]
            if urlparse(redirect_uri).hostname != "app.example" or response_type != "code":
                self._send_json(400, {"error": "invalid_request",
                                      "error_description": "invalid redirect_uri"})
                return
            self._send(200, "<html>login</html>", {"Content-Type": "text/html"})
            return
        if path == "/oauth/authorize-login":
            self._send(200, "<html>login</html>", {"Content-Type": "text/html"})
            return
        if path in ("/coupon/state-vuln", "/coupon/state-safe"):
            kind = path.rsplit("-", 1)[1]
            with self.lock:
                count = self.race_counts[kind]
            self._send_json(200, {"count": count})
            return
        if path == "/dashboard":
            with self.lock:
                comment = self.stored.get("vuln", "")
            rendered = re.sub(r"\{\{(\d+)\*(\d+)\}\}",
                              lambda m: str(int(m.group(1)) * int(m.group(2))),
                              comment)
            self._send(200, "<html>dashboard %s</html>" % rendered,
                       {"Content-Type": "text/html"})
            return
        if path == "/comments-page":
            with self.lock:
                comment = self.stored.get("safe", "")
            self._send(200, "<html>comments %s</html>" % comment,
                       {"Content-Type": "text/html"})
            return
        if path == "/feed":
            self._send(200, "<html>feed, nothing stored here</html>",
                       {"Content-Type": "text/html"})
            return
        self._send(404, "nope")

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        body = self._read_body()
        self._record(body)

        if path in ("/coupon/redeem-vuln", "/coupon/redeem-safe"):
            kind = path.rsplit("-", 1)[1]
            if kind == "vuln":
                with self.lock:
                    seen = self.race_counts[kind]
                time.sleep(0.08)  # non-atomic check-then-apply window
                if seen != 0:
                    self._send_json(409, {"error": "already redeemed"})
                    return
                with self.lock:
                    self.race_counts[kind] += 1
                    count = self.race_counts[kind]
                self._send_json(200, {"ok": True, "count": count})
                return
            with self.lock:
                if self.race_counts[kind] != 0:
                    count = None
                else:
                    self.race_counts[kind] += 1
                    count = self.race_counts[kind]
            if count is None:
                self._send_json(409, {"error": "already redeemed"})
            else:
                self._send_json(200, {"ok": True, "count": count})
            return
        if path in ("/coupon/revert-vuln", "/coupon/revert-safe"):
            kind = path.rsplit("-", 1)[1]
            with self.lock:
                self.race_counts[kind] = max(0, self.race_counts[kind] - 1)
                count = self.race_counts[kind]
            self._send_json(200, {"ok": True, "count": count})
            return
        if path == "/coupon/redeem-pattern":
            self._send_json(200, {"ok": True})
            return
        if path == "/marker/claim-benign":
            self._send_json(200, {"ok": True})
            return
        if path in _GQL_MUTATIONS:
            self._handle_graphql(path, body)
            return
        if path in ("/profile/comment", "/profile/comment-safe", "/profile/reflect"):
            try:
                obj = json.loads(body) if body.strip().startswith("{") else {}
            except Exception:
                obj = {}
            comment = str(obj.get("comment") or "")
            if path == "/profile/comment":
                with self.lock:
                    self.stored["vuln"] = comment
                self._send_json(201, {"ok": True})
            elif path == "/profile/comment-safe":
                with self.lock:
                    self.stored["safe"] = comment
                self._send_json(201, {"ok": True})
            else:
                self._send_json(200, {"echo": comment})
            return
        self._send(404, "nope")

    def _handle_graphql(self, path, body):
        try:
            query = str(json.loads(body).get("query") or "")
        except Exception:
            query = ""
        authed = self.headers.get("Authorization") == "Bearer ws-test-auth"
        if "__schema" in query:
            if path == "/graphql-safe" and not authed:
                self._send_json(401, {"errors": [{"message": "unauthorized"}]})
                return
            self._send_json(200, _gql_schema(_GQL_MUTATIONS[path]))
            return
        match = re.search(r"mutation\s*\{\s*(\w+)", query)
        field = match.group(1) if match else ""
        with self.lock:
            self.gql_executed.append((path, field))
            if field in ("deleteUser", "transferFunds"):
                self.gql_sensitive_executed = True
        if field == "ping":
            if path in ("/graphql-safe", "/graphql-tentative") and not authed:
                self._send_json(200, {"data": {"ping": None},
                                      "errors": [{"message": "unauthorized"}]})
                return
            marker = re.search(r"(wsgql[0-9a-f]+)", query)
            self._send_json(200, {"data": {"ping": marker.group(1) if marker else "pong"}})
            return
        self._send_json(200, {"data": {field: True}})


def _make_jwt(secret, alg="HS256"):
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384}[alg]

    def enc(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    signing_input = "%s.%s" % (enc({"alg": alg, "typ": "JWT"}),
                               enc({"sub": "ws-user", "exp": 4102444800}))
    signature = hmac.new(secret.encode("utf-8"), signing_input.encode("ascii"),
                         digest).digest()
    return "%s.%s" % (signing_input,
                      base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="))


class CriticalChecksTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), CriticalMockHandler)
        cls.server.handle_error = lambda *args: None  # client close races
        cls.port = cls.server.server_address[1]
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self):
        CriticalMockHandler.reset()

    def session(self, headers=None):
        return PersistentSession(timeout=5, default_headers=headers or {})

    def url(self, path):
        return self.base + path

    def assert_finding_shape(self, findings):
        for finding in findings:
            for key in ("vulnerable", "name", "type", "severity", "confidence",
                        "url", "location", "method", "param", "evidence",
                        "detail", "cwe", "poc_curl", "check", "remediation"):
                self.assertIn(key, finding)
            self.assertIn(finding["confidence"], ("confirmed", "firm", "tentative"))
            self.assertIn(finding["severity"], ("CRITICAL", "HIGH", "MEDIUM", "LOW"))
            self.assertTrue(finding["poc_curl"].startswith("curl "))

    # -- 1. Race condition ---------------------------------------------------
    def _race_candidate(self, kind):
        return {
            "url": self.url("/coupon/redeem-%s" % kind), "method": "POST",
            "json": {"code": "WS-TEST-COUPON"}, "single_use": True,
            "verify_url": self.url("/coupon/state-%s" % kind),
            "revert": {"url": self.url("/coupon/revert-%s" % kind),
                       "method": "POST", "json": {"code": "WS-TEST-COUPON"}},
        }

    def test_race_confirmed_with_state_proof_and_cleanup(self):
        with self.session() as sess:
            findings = check_race_condition(
                sess, self.base, candidates=[self._race_candidate("vuln")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "confirmed")
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assert_finding_shape(findings)
        # Extra applications were reverted: exactly one redemption remains.
        self.assertEqual(CriticalMockHandler.race_counts["vuln"], 1)

    def test_race_safe_atomic_endpoint_no_finding(self):
        with self.session() as sess:
            findings = check_race_condition(
                sess, self.base, candidates=[self._race_candidate("safe")])
        self.assertEqual(findings, [])
        self.assertEqual(CriticalMockHandler.race_counts["safe"], 1)

    def test_race_pattern_only_tentative_and_never_probed(self):
        candidate = {"url": self.url("/coupon/redeem-pattern"), "method": "POST",
                     "json": {"code": "WS-TEST-COUPON"}}
        with self.session() as sess:
            findings = check_race_condition(sess, self.base, candidates=[candidate])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "tentative")
        probed = [entry for entry in CriticalMockHandler.log
                  if entry[1] == "/coupon/redeem-pattern"]
        self.assertEqual(probed, [])  # no state-changing request was sent

    def test_race_multiple_accepted_without_state_proof_not_confirmed(self):
        candidate = {"url": self.url("/marker/claim-benign"), "method": "POST",
                     "json": {"marker": "ws"}, "benign_marker": True}
        with self.session() as sess:
            findings = check_race_condition(sess, self.base, candidates=[candidate])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "tentative")

    # -- 2. Cache poisoning --------------------------------------------------
    def test_cache_poisoning_confirmed_isolated_by_buster(self):
        with self.session() as sess:
            findings = check_cache_poisoning(
                sess, self.base, urls=[self.url("/cache-vuln")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "confirmed")
        self.assert_finding_shape(findings)
        entries = [e for e in CriticalMockHandler.log if e[1] == "/cache-vuln"]
        self.assertEqual(len(entries), 3)  # baseline + probe + verify
        for _method, _path, query, _headers, _body in entries:
            self.assertIn("ws_cb=", query)  # every request is buster-isolated
        probe = [e for e in entries if "x-forwarded-host" in e[3]]
        verify = [e for e in entries if "x-forwarded-host" not in e[3]
                  and e[2] == probe[0][2]]
        self.assertEqual(len(probe), 1)
        self.assertEqual(len(verify), 1)  # clean request, same buster URL

    def test_cache_safe_vary_no_finding(self):
        with self.session() as sess:
            findings = check_cache_poisoning(
                sess, self.base, urls=[self.url("/cache-safe")])
        self.assertEqual(findings, [])

    def test_cache_reflection_without_persistence_tentative(self):
        with self.session() as sess:
            findings = check_cache_poisoning(
                sess, self.base, urls=[self.url("/cache-reflect")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "tentative")

    def test_cache_plain_text_echo_no_finding(self):
        with self.session() as sess:
            findings = check_cache_poisoning(
                sess, self.base, urls=[self.url("/cache-plain")])
        self.assertEqual(findings, [])

    # -- 3. Password-reset poisoning -----------------------------------------
    def test_password_reset_poisoning_firm_get_only(self):
        with self.session() as sess:
            findings = check_password_reset_poisoning(
                sess, self.base, urls=[self.url("/forgot-vuln")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "firm")
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assert_finding_shape(findings)
        # Safety boundary: only GETs, no reset submission, no email target.
        self.assertTrue(CriticalMockHandler.log)
        for method, _path, query, _headers, body in CriticalMockHandler.log:
            self.assertEqual(method, "GET")
            self.assertNotIn("email", query)
            self.assertEqual(body, "")

    def test_password_reset_safe_plain_echo_no_finding(self):
        with self.session() as sess:
            findings = check_password_reset_poisoning(
                sess, self.base, urls=[self.url("/forgot-safe")])
        self.assertEqual(findings, [])
        self.assertTrue(all(e[0] == "GET" for e in CriticalMockHandler.log))

    def test_password_reset_host_header_variant(self):
        with self.session() as sess:
            findings = check_password_reset_poisoning(
                sess, self.base, urls=[self.url("/forgot-host")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["param"], "Host")
        self.assertEqual(findings[0]["confidence"], "firm")

    # -- 4. OAuth flow abuse ---------------------------------------------------
    def _oauth_url(self, path, **overrides):
        params = {
            "client_id": "ws-client",
            "redirect_uri": "https://app.example/callback",
            "response_type": "code",
            "state": "ws-state-value",
            "code_challenge": "ws-challenge-value",
            "code_challenge_method": "S256",
        }
        params.update(overrides)
        query = "&".join("%s=%s" % (k, v) for k, v in params.items() if v is not None)
        return "%s%s?%s" % (self.base, path, query)

    def test_oauth_redirect_uri_bypass_confirmed(self):
        with self.session() as sess:
            findings = check_oauth_flow(
                sess, self.base, urls=[self._oauth_url("/oauth/authorize-vuln")])
        confirmed = [f for f in findings if f["confidence"] == "confirmed"]
        self.assertTrue(confirmed)
        self.assertEqual(confirmed[0]["severity"], "CRITICAL")
        self.assertIn("ws-oauth-check.example", confirmed[0]["poc_curl"])
        self.assert_finding_shape(findings)
        # Redirects to the attacker host are never followed: every request
        # stayed on the fake authorization server and was a GET.
        self.assertTrue(all(e[0] == "GET" for e in CriticalMockHandler.log))

    def test_oauth_safe_strict_validation_no_finding(self):
        with self.session() as sess:
            findings = check_oauth_flow(
                sess, self.base, urls=[self._oauth_url("/oauth/authorize-safe")])
        self.assertEqual(findings, [])
        # Baseline request must preserve state/PKCE on the wire (only the
        # report/PoC rendering redacts them).
        self.assertTrue(any("state=ws-state-value" in e[2]
                            for e in CriticalMockHandler.log))

    def test_oauth_login_page_trap_tentative_not_confirmed(self):
        with self.session() as sess:
            findings = check_oauth_flow(
                sess, self.base, urls=[self._oauth_url("/oauth/authorize-login")])
        self.assertTrue(findings)
        self.assertTrue(all(f["confidence"] == "tentative" for f in findings))

    def test_oauth_missing_state_and_pkce_passive(self):
        url = self._oauth_url("/oauth/authorize-safe", state=None,
                              code_challenge=None, code_challenge_method=None)
        with self.session() as sess:
            findings = check_oauth_flow(sess, self.base, urls=[url])
        names = " ".join(f["name"] for f in findings)
        self.assertIn("state", names)
        self.assertIn("PKCE", names)
        self.assertTrue(all(f["confidence"] != "confirmed" for f in findings))

    # -- 5. GraphQL mutation authz -------------------------------------------
    def test_graphql_unauth_benign_mutation_firm_sensitive_never_run(self):
        with self.session(AUTH_HEADERS) as sess:
            findings = check_graphql_mutation_authz(
                sess, self.base, endpoints=[self.url("/graphql-vuln")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "firm")
        self.assertEqual(findings[0]["severity"], "HIGH")
        self.assertIn("deleteUser", findings[0]["evidence"])
        self.assert_finding_shape(findings)
        self.assertFalse(CriticalMockHandler.gql_sensitive_executed)
        executed_fields = [field for _path, field in CriticalMockHandler.gql_executed]
        self.assertEqual(executed_fields, ["ping"])

    def test_graphql_safe_auth_gated_no_finding(self):
        with self.session(AUTH_HEADERS) as sess:
            findings = check_graphql_mutation_authz(
                sess, self.base, endpoints=[self.url("/graphql-safe")])
        self.assertEqual(findings, [])
        self.assertFalse(CriticalMockHandler.gql_sensitive_executed)

    def test_graphql_introspection_only_tentative(self):
        with self.session(AUTH_HEADERS) as sess:
            findings = check_graphql_mutation_authz(
                sess, self.base, endpoints=[self.url("/graphql-tentative")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "tentative")
        self.assertFalse(CriticalMockHandler.gql_sensitive_executed)

    def test_graphql_public_benign_only_no_finding(self):
        with self.session(AUTH_HEADERS) as sess:
            findings = check_graphql_mutation_authz(
                sess, self.base, endpoints=[self.url("/graphql-public")])
        self.assertEqual(findings, [])

    # -- 6. WebSocket authz ----------------------------------------------------
    def test_websocket_private_unauth_and_cswsh(self):
        ws_url = "ws://127.0.0.1:%d/ws/private" % self.port
        with self.session(AUTH_HEADERS) as sess:
            findings = check_websocket_authz(sess, self.base, urls=[ws_url])
        self.assertEqual(len(findings), 2)
        by_name = {f["name"]: f for f in findings}
        unauth = by_name["Unauthenticated WebSocket Channel Accepted"]
        self.assertEqual(unauth["confidence"], "confirmed")  # data frame pushed
        self.assertIn("userid", unauth["evidence"])
        cswsh = [f for f in findings if "CSWSH" in f["name"]][0]
        self.assertEqual(cswsh["confidence"], "confirmed")
        self.assert_finding_shape(findings)
        blob = json.dumps(findings)
        self.assertNotIn("ws-session-value", blob)   # cookie redacted in PoC
        self.assertNotIn("ws-test-auth", blob)
        self.assertNotIn("a@example.test", blob)     # payload values not recorded

    def test_websocket_safe_auth_and_origin_no_finding(self):
        ws_url = "ws://127.0.0.1:%d/ws/safe" % self.port
        with self.session(AUTH_HEADERS) as sess:
            findings = check_websocket_authz(sess, self.base, urls=[ws_url])
        self.assertEqual(findings, [])

    def test_websocket_public_no_auth_no_finding(self):
        ws_url = "ws://127.0.0.1:%d/ws/public" % self.port
        with self.session() as sess:
            findings = check_websocket_authz(sess, self.base, urls=[ws_url])
        self.assertEqual(findings, [])

    # -- 7. JWT weak secret (offline) ------------------------------------------
    def test_jwt_weak_secret_confirmed_and_masked(self):
        secret = "super" + "secret"
        token = _make_jwt(secret)
        findings = check_jwt_weak_secret(
            [{"token": token, "source": "Header:Authorization"}],
            target_url=self.base)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "confirmed")
        self.assertEqual(findings[0]["severity"], "CRITICAL")
        self.assertIn("s*** (len=%d)" % len(secret), findings[0]["evidence"])
        blob = json.dumps(findings)
        self.assertNotIn(secret, blob)       # secret never appears in full
        self.assertNotIn(token, blob)        # nor does the token itself
        self.assert_finding_shape(findings)
        self.assertEqual(CriticalMockHandler.log, [])  # fully offline

    def test_jwt_weak_secret_hs384(self):
        findings = check_jwt_weak_secret([_make_jwt("jwt" + "secret", alg="HS384")],
                                         target_url=self.base)
        self.assertEqual(len(findings), 1)
        self.assertIn("HS384", findings[0]["name"])

    def test_jwt_strong_secret_and_malformed_no_finding(self):
        strong = _make_jwt("ws-strong-" + "x9f2" * 12)
        self.assertEqual(check_jwt_weak_secret([strong], target_url=self.base), [])
        self.assertEqual(check_jwt_weak_secret(["not-a-jwt", ""], target_url=self.base), [])
        none_alg = _make_jwt("whatever").rsplit(".", 1)[0] + "."
        self.assertEqual(check_jwt_weak_secret([none_alg], target_url=self.base), [])

    # -- 8. Second-order injection ---------------------------------------------
    def _second_order_vector(self, path):
        return {"method": "POST", "url": self.url(path), "param": "comment",
                "content_type": "json", "sibling_fields": {"author": "ws-test"}}

    def test_second_order_ssti_confirmed(self):
        with self.session() as sess:
            findings = check_second_order_injection(
                sess, self.base,
                vectors=[self._second_order_vector("/profile/comment")],
                observation_urls=[self.url("/dashboard")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "confirmed")
        self.assertEqual(findings[0]["severity"], "CRITICAL")
        self.assert_finding_shape(findings)

    def test_second_order_literal_render_tentative(self):
        with self.session() as sess:
            findings = check_second_order_injection(
                sess, self.base,
                vectors=[self._second_order_vector("/profile/comment-safe")],
                observation_urls=[self.url("/comments-page")])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["confidence"], "tentative")

    def test_second_order_reflection_only_no_finding(self):
        with self.session() as sess:
            findings = check_second_order_injection(
                sess, self.base,
                vectors=[self._second_order_vector("/profile/reflect")],
                observation_urls=[self.url("/feed")])
        self.assertEqual(findings, [])

    def test_second_order_no_observation_page_no_probing(self):
        with self.session() as sess:
            findings = check_second_order_injection(
                sess, self.base,
                vectors=[self._second_order_vector("/profile/comment")],
                observation_urls=[])
        self.assertEqual(findings, [])
        self.assertEqual(CriticalMockHandler.log, [])

    # -- Runner ------------------------------------------------------------------
    def test_runner_all_checks_list_shape_and_redaction(self):
        token = _make_jwt("super" + "secret")
        context = {
            "race_candidates": [self._race_candidate("vuln")],
            "cache_urls": [self.url("/cache-vuln")],
            "password_reset_urls": [self.url("/forgot-vuln")],
            "oauth_urls": [self._oauth_url("/oauth/authorize-vuln")],
            "graphql_endpoints": [self.url("/graphql-vuln")],
            "websocket_urls": ["ws://127.0.0.1:%d/ws/private" % self.port],
            "observed_tokens": [{"token": token, "source": "Header:Authorization"}],
            "second_order_vectors": [self._second_order_vector("/profile/comment")],
            "observation_urls": [self.url("/dashboard")],
        }
        with self.session(AUTH_HEADERS) as sess:
            findings = run_critical_checks(self.base, session=sess, context=context)
        self.assertIsInstance(findings, list)
        self.assertEqual({f["check"] for f in findings}, set(CHECKS))
        self.assert_finding_shape(findings)
        blob = json.dumps(findings)
        for leaked in ("ws-session-value", "ws-test-auth", token, "super" + "secret"):
            self.assertNotIn(leaked, blob)
        self.assertFalse(CriticalMockHandler.gql_sensitive_executed)
        # Sorted by severity: CRITICAL findings first.
        severities = [f["severity"] for f in findings]
        self.assertEqual(severities[0], "CRITICAL")

    def test_runner_checks_subset_and_budget_clamp(self):
        token = _make_jwt("super" + "secret")
        with self.session() as sess:
            findings = run_critical_checks(
                self.base, session=sess, checks=["jwt_weak_secret"],
                observed_tokens=[token],
                cache_urls=[self.url("/cache-vuln")])
        self.assertEqual([f["check"] for f in findings], ["jwt_weak_secret"])
        # Budget 0 disables a checker; an oversized budget is clamped to cap.
        with self.session() as sess:
            findings = run_critical_checks(
                self.base, session=sess, checks=["cache_poisoning"],
                cache_urls=[self.url("/cache-vuln")],
                budgets={"cache_poisoning": 0})
        self.assertEqual(findings, [])
        with self.session() as sess:
            findings = check_cache_poisoning(
                sess, self.base,
                urls=[self.url("/cache-vuln")] * 10, budget=999)
        self.assertEqual(len(findings), 1)  # deduped candidates, bounded


if __name__ == "__main__":
    unittest.main()
