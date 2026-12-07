"""
Comprehensive offline tests for Web-Sentinel v4.0 advanced upgrades:
- HTTP Client v2: max_bytes cap, 429 retry/Retry-After, Cookie Jar, telemetry, cancel_event
- Unified Scope matching (--exclude edge cases)
- Secrets scanner + Shannon entropy filtering
- Parameter miner (reflection, status-change, baseline guard)
- Header policy quality inspection (WEAK CSP/HSTS/XFO)
- Crawler v2 (concurrent BFS, robots.txt/sitemap.xml seeding, passive CSRF check)
- DAST v2 (per-path dedup, JSON body API vectors, concurrent fast checks)
- Module 10: TLS/SSL metadata analyzer (expiry, mismatch, weak TLS/cipher, SAN extraction)
- Module 11: DNS & Email Security analyzer (SPF, DMARC, CAA, Dangling CNAME)
- API Discovery (OpenAPI 3 & Swagger 2 parsing -> JSON vectors)
- Template Engine v2 (multi-step chained requests, {{Hostname}} vars, size matcher, tags/severity, validator)
- SQLite Storage (scans, trends, triage, schedules) + Config Profiles & Ignore Baseline
- Monitor diff evaluation & Notifier (Slack / Generic Webhook)
- Web Dashboard v2 (SSE stream, triage API, schedules API, trends API, custom templates, optional auth token)
"""

import os
import sys
import json
import time
import tempfile
import threading
import unittest
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.concurrency import ScanCancelled
from core.http_client import PersistentSession, HttpTelemetry
from core.scope import is_excluded, in_scope
from core.secrets import scan_secrets, shannon_entropy
from core.config_profile import (
    finding_fingerprint, load_config_profile, load_ignore_rules, apply_suppressions,
)
from core.storage import SentinelStore, compute_risk_score
from core.reporter import Reporter
from core.monitor import evaluate_and_alert_diff
from core.notify import Notifier
from modules.headers_tech import inspect_header_quality
from modules.param_miner import mine_parameters
from modules.crawler import run_web_crawler
from modules.dast_scanner import run_dast_audit
from modules.tls_audit import analyze_tls_metadata
from modules.dns_audit import analyze_dns_records, run_dns_audit
from modules.api_audit import parse_openapi_spec, run_api_discovery
from modules.templates_scanner import evaluate_template, validate_template, load_templates
from webui.server import create_server


class AdvancedMockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    rate_limit_hits = 0
    webhook_received = []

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

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)

        if path == "/huge":
            self._send(200, "A" * 50000, {"Content-Type": "text/plain"})
            return

        if path == "/throttle":
            AdvancedMockHandler.rate_limit_hits += 1
            if AdvancedMockHandler.rate_limit_hits == 1:
                self._send(429, "Too Many Requests", {"Retry-After": "0.05"})
            else:
                self._send(200, "recovered-ok", {"Content-Type": "text/plain"})
            return

        if path == "/set-cookie":
            self._send(200, "cookie-set", {"Set-Cookie": "jar_sid=jar123; Path=/"})
            return

        if path == "/echo-cookie":
            self._send(200, self.headers.get("Cookie", ""), {"Content-Type": "text/plain"})
            return

        if path == "/mine":
            if "secret_flag" in qs:
                self._send(200, f"Found flag: {qs['secret_flag'][0]}", {"Content-Type": "text/html"})
            elif "mode" in qs:
                self._send(400, "Bad mode parameter", {"Content-Type": "text/plain"})
            else:
                self._send(200, "Normal page content", {"Content-Type": "text/html"})
            return

        if path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /hidden-panel\nSitemap: /sitemap.xml\n",
                       {"Content-Type": "text/plain"})
            return

        if path == "/sitemap.xml":
            host = self.headers.get("Host", "127.0.0.1")
            xml = f"<urlset><url><loc>http://{host}/from-sitemap</loc></url></urlset>"
            self._send(200, xml, {"Content-Type": "application/xml"})
            return

        if path == "/":
            html = """<html><body>
            <a href="/search?id=1">Search</a>
            <a href="/profile?id=1">Profile</a>
            <form method="POST" action="/transfer"><input name="amount"></form>
            <form method="POST" action="/safe"><input name="csrf_token" type="hidden"><input name="msg"></form>
            </body></html>"""
            self._send(200, html, {"Content-Type": "text/html"})
            return

        if path in ("/hidden-panel", "/from-sitemap"):
            self._send(200, f"<html><body>Visited {path}</body></html>", {"Content-Type": "text/html"})
            return

        if path in ("/search", "/profile"):
            val = qs.get("id", [""])[0]
            self._send(200, f"<html><body>Result on {path}: {val}</body></html>", {"Content-Type": "text/html"})
            return

        if path == "/openapi.json":
            spec = {
                "openapi": "3.0.1",
                "info": {"title": "Mock API", "version": "1.0"},
                "paths": {
                    "/api/echo": {
                        "post": {
                            "requestBody": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {"query": {"type": "string"}},
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
            }
            self._send(200, json.dumps(spec), {"Content-Type": "application/json"})
            return

        if path == "/step1":
            self._send(200, 'token="abc987xyz"', {"Content-Type": "text/plain"})
            return

        if path == "/step2":
            tok = qs.get("t", [""])[0]
            if tok == "abc987xyz":
                self._send(200, "CHAINED_OK_MATCHED", {"Content-Type": "text/plain"})
            else:
                self._send(403, "Forbidden", {"Content-Type": "text/plain"})
            return

        self._send(404, "Not Found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        if self.path == "/api/echo":
            try:
                data = json.loads(raw)
                q = str(data.get("query", ""))
                if "'" in q:
                    self._send(500, "SQL syntax error near MySQL query", {"Content-Type": "text/html"})
                else:
                    self._send(200, f"<html><body>{q}</body></html>", {"Content-Type": "text/html"})
            except Exception:
                self._send(400, "Bad JSON")
            return
        if self.path == "/webhook-sink":
            AdvancedMockHandler.webhook_received.append(json.loads(raw or "{}"))
            self._send(200, '{"ok":true}', {"Content-Type": "application/json"})
            return
        self._send(200, "ok")


class HttpClientAndScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), AdvancedMockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_max_bytes_truncation_and_keepalive_recovery(self):
        with PersistentSession(max_bytes=2048) as sess:
            r1 = sess.request("GET", f"{self.base_url}/huge")
            self.assertTrue(r1["truncated"])
            self.assertEqual(len(r1["bytes"]), 2048)
            # Next request still works cleanly because truncated socket was dropped
            r2 = sess.request("GET", f"{self.base_url}/step1")
            self.assertEqual(r2["status"], 200)
            self.assertFalse(r2["truncated"])

    def test_429_retry_and_telemetry(self):
        AdvancedMockHandler.rate_limit_hits = 0
        tel = HttpTelemetry()
        with PersistentSession(max_retries=2, telemetry=tel) as sess:
            resp = sess.request("GET", f"{self.base_url}/throttle")
        self.assertEqual(resp["status"], 200)
        self.assertEqual(resp["body"], "recovered-ok")
        stats = tel.snapshot()
        self.assertEqual(stats["throttled"], 1)
        self.assertGreaterEqual(stats["retries"], 1)
        self.assertEqual(stats["requests"], 2)

    def test_cookie_jar_and_explicit_override(self):
        with PersistentSession(default_headers={"Cookie": "cli_sid=cli999"}) as sess:
            sess.request("GET", f"{self.base_url}/set-cookie")
            r = sess.request("GET", f"{self.base_url}/echo-cookie")
            self.assertIn("jar_sid=jar123", r["body"])
            self.assertIn("cli_sid=cli999", r["body"])

    def test_cooperative_cancellation(self):
        ev = threading.Event()
        ev.set()
        with PersistentSession(cancel_event=ev) as sess:
            with self.assertRaises(ScanCancelled):
                sess.request("GET", f"{self.base_url}/step1")

    def test_scope_exclude_edge_cases(self):
        # Previously pat.strip("/*") in path would match everything on "/*" or "/"
        self.assertTrue(is_excluded("https://example.com/", ["/"]))
        self.assertFalse(is_excluded("https://example.com/about", ["/"]))
        self.assertTrue(is_excluded("https://example.com/logout", ["/logout"]))
        self.assertTrue(is_excluded("https://example.com/logout/now", ["/logout"]))
        self.assertFalse(is_excluded("https://example.com/logout-help", ["/logout"]))
        self.assertTrue(is_excluded("https://example.com/admin/delete/42", ["/admin/delete*"]))
        self.assertTrue(in_scope("https://example.com/app", ["/admin/delete*"]))


class SecretsHeadersAndParamMinerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), AdvancedMockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_secrets_high_signal_and_entropy_filter(self):
        low_ent = 'const api_key = "aaaaaaaaaaaaaaa";'  # low entropy placeholder -> ignored
        self.assertEqual(scan_secrets(low_ent, source="app.js"), [])
        self.assertLess(shannon_entropy("aaaaaaaaaaaa"), 1.0)

        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_slack = "xoxb" + "-1234567890-" + "abcdefghijklmno"
        sample = (
            f'const aws = "{fake_aws}";\n'
            'const db = "postgresql://admin:S3cr3tP4ss!@db.internal:5432/prod";\n'
            f'const token = "{fake_slack}";\n'
        )
        found = scan_secrets(sample, source="bundle.js")
        types = {f["type"] for f in found}
        self.assertIn("AWS Access Key ID", types)
        self.assertIn("Database Connection URI with Credentials", types)
        self.assertIn("Slack Token", types)
        # Ensure raw values are masked
        for f in found:
            self.assertNotIn("S3cr3tP4ss!", f["evidence"])
            self.assertNotIn(fake_aws, f["evidence"])

    def test_header_quality_inspection(self):
        weak = inspect_header_quality({
            "strict-transport-security": "max-age=60",
            "content-security-policy": "default-src * 'unsafe-inline'",
            "x-content-type-options": "invalid",
            "referrer-policy": "unsafe-url",
        })
        flagged = {w["header"] for w in weak}
        self.assertIn("Strict-Transport-Security", flagged)
        self.assertIn("Content-Security-Policy", flagged)
        self.assertIn("X-Content-Type-Options", flagged)
        self.assertIn("Referrer-Policy", flagged)

        strong = inspect_header_quality({
            "strict-transport-security": "max-age=31536000; includeSubDomains",
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
        })
        self.assertEqual(strong, [])

    def test_param_miner_reflection_and_status_change(self):
        res = mine_parameters(
            f"{self.base_url}/mine",
            candidates=["unused_a", "secret_flag", "mode"],
            threads=3,
        )
        by_param = {d["param"]: d["signal"] for d in res["discovered"]}
        self.assertEqual(by_param.get("secret_flag"), "reflected")
        self.assertTrue(str(by_param.get("mode", "")).startswith("status-change:"))
        self.assertNotIn("unused_a", by_param)


class CrawlerDastApiTemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), AdvancedMockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_crawler_robots_sitemap_and_csrf_check(self):
        c_res = run_web_crawler(self.base_url, max_pages=15, threads=4, mine_params=False)
        self.assertGreaterEqual(c_res["robots_sitemap_seeds"], 2)
        # /transfer lacks CSRF field, /safe has csrf_token
        csrf_actions = [c["action"] for c in c_res["csrf_issues"]]
        self.assertTrue(any(a.endswith("/transfer") for a in csrf_actions))
        self.assertFalse(any(a.endswith("/safe") for a in csrf_actions))

    def test_api_discovery_and_json_dast_with_per_path_dedup(self):
        api_res = run_api_discovery(self.base_url)
        self.assertEqual(len(api_res["specs_found"]), 1)
        self.assertEqual(len(api_res["api_vectors"]), 1)
        self.assertEqual(api_res["api_vectors"][0]["content_type"], "json")

        # Test DAST with two distinct GET endpoints sharing param name 'id' + JSON API vector
        d_res = run_dast_audit(
            self.base_url,
            discovered_endpoints=[f"{self.base_url}/search?id=1", f"{self.base_url}/profile?id=1"],
            api_vectors=api_res["api_vectors"],
            enable_blind=False,
            threads=4,
        )
        xss_urls = [f["url"] for f in d_res["findings"] if "XSS" in f["type"]]
        # Both /search and /profile must be reported (not dropped by per-param dedup!)
        self.assertTrue(any("/search" in u for u in xss_urls), xss_urls)
        self.assertTrue(any("/profile" in u for u in xss_urls), xss_urls)
        # JSON API vector must trigger Error-Based SQLi on /api/echo
        self.assertTrue(any("SQL Injection" in f["type"] and "/api/echo" in f["url"] for f in d_res["findings"]))

    def test_template_engine_v2_multistep_vars_size_and_validator(self):
        tmpl = {
            "id": "chained_test_rule",
            "name": "Chained Token Verification",
            "severity": "HIGH",
            "category": "Test",
            "tags": ["chained", "api"],
            "requests": [
                {
                    "method": "GET",
                    "path": "/step1",
                    "extract_vars": [{"name": "tok", "part": "body", "regex": 'token="([^"]+)"', "group": 1}],
                },
                {
                    "method": "GET",
                    "path": "/step2?t={{tok}}",
                    "headers": {"X-Target-Host": "{{Hostname}}"},
                },
            ],
            "matchers": [
                {"type": "status", "values": [200]},
                {"type": "word", "words": ["CHAINED_OK_MATCHED"]},
                {"type": "size", "min": 10, "max": 100},
            ],
        }
        ok, errs = validate_template(tmpl)
        self.assertTrue(ok, errs)

        with PersistentSession() as sess:
            hit = evaluate_template(sess, self.base_url, tmpl)
        self.assertIsNotNone(hit)
        self.assertEqual(hit["id"], "chained_test_rule")

        bad_ok, bad_errs = validate_template({"id": "x", "severity": "INVALID"})
        self.assertFalse(bad_ok)
        self.assertTrue(len(bad_errs) >= 2)

        # Bundled templates count should be >= 35 and all valid
        bundled = load_templates()
        self.assertGreaterEqual(len(bundled), 35)
        for t in bundled:
            valid, t_errs = validate_template(t)
            self.assertTrue(valid, f"{t.get('id')}: {t_errs}")


class TlsAndDnsAuditTests(unittest.TestCase):
    def test_tls_metadata_analyzer(self):
        cert = {
            "subject": ((("commonName", "other.example.com"),),),
            "issuer": ((("commonName", "other.example.com"),),),
            "subjectAltName": (("DNS", "api.example.com"), ("DNS", "staging.example.com")),
            "notAfter": "Jan 01 00:00:00 2020 GMT",
        }
        res = analyze_tls_metadata(
            cert=cert,
            protocol="TLSv1.1",
            cipher=("RC4-SHA", "TLSv1.1", 128),
            hostname="app.example.com",
            now_ts=1700000000.0,
            verified=False,
            verify_error="self-signed certificate",
        )
        names = [f["name"] for f in res["findings"]]
        self.assertIn("Expired TLS Certificate", names)
        self.assertIn("Self-Signed TLS Certificate", names)
        self.assertIn("TLS Certificate Hostname Mismatch", names)
        self.assertTrue(any("Deprecated TLS Protocol" in n for n in names))
        self.assertTrue(any("Weak TLS Cipher" in n for n in names))
        self.assertIn("api.example.com", res["san_subdomains"])

    def test_dns_analyzer_and_dangling_cname(self):
        res = analyze_dns_records(
            domain="example.com",
            txt_records=["v=spf1 +all"],
            dmarc_records=["v=DMARC1; p=none;"],
            caa_records=[],
            mx_records=["10 mail.example.com"],
            ns_records=["ns1.example.com"],
            cname_checks=[{"subdomain": "blog.example.com", "cname": "old.github.io", "target_status": 3, "resolves": False}],
        )
        names = [f["name"] for f in res["findings"]]
        self.assertIn("Overly Permissive SPF Record (+all)", names)
        self.assertIn("DMARC Policy Set to Monitoring Only (p=none)", names)
        self.assertIn("Missing CAA DNS Record", names)
        self.assertIn("Single Authoritative Nameserver", names)
        self.assertTrue(any("Dangling CNAME" in n for n in names))

        # Test run_dns_audit with mock resolver
        def mock_resolver(name, rtype):
            if name == "ok.example" and rtype == "TXT":
                return {"status": 0, "answers": ["v=spf1 -all"]}
            if name == "_dmarc.ok.example" and rtype == "TXT":
                return {"status": 0, "answers": ["v=DMARC1; p=reject;"]}
            if name == "ok.example" and rtype == "CAA":
                return {"status": 0, "answers": ['0 issue "letsencrypt.org"']}
            if name == "ok.example" and rtype == "NS":
                return {"status": 0, "answers": ["ns1.ok.example", "ns2.ok.example"]}
            return {"status": 0, "answers": []}

        clean = run_dns_audit("ok.example", resolver=mock_resolver)
        self.assertEqual(clean["findings"], [])


class StorageSuppressionMonitorAndWebUiV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = ThreadingHTTPServer(("127.0.0.1", 0), AdvancedMockHandler)
        cls.target_url = f"http://127.0.0.1:{cls.target.server_address[1]}"
        threading.Thread(target=cls.target.serve_forever, daemon=True).start()

        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.token = "test-secret-token-42"
        cls.httpd = create_server(
            "127.0.0.1", 0, cls.tmpdir.name, auth_token=cls.token, start_scheduler=False
        )
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.target.shutdown()
        cls.target.server_close()
        cls.tmpdir.cleanup()

    def _req(self, method, path, body=None, token=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": f"127.0.0.1:{self.port}"}
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
            hdrs["Origin"] = f"http://127.0.0.1:{self.port}"
        elif method == "DELETE":
            hdrs["Origin"] = f"http://127.0.0.1:{self.port}"
        hdrs.update(headers or {})
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp, raw

    def test_storage_suppression_and_diff_webhook(self):
        with tempfile.TemporaryDirectory() as td:
            store = SentinelStore(os.path.join(td, "test.db"))
            f1 = {"severity": "LOW", "module": "Security Headers & Tech", "title": "Missing Headers", "location": "https://a.test", "detail": "HSTS"}
            f2 = {"severity": "CRITICAL", "module": "DAST Injection Audit", "title": "SQL Injection", "location": "https://a.test/id", "detail": "err"}
            f1["fingerprint"] = finding_fingerprint(f1)
            f2["fingerprint"] = finding_fingerprint(f2)

            store.save_scan("scan1", "a.test", "a.test", "https://a.test", "done", ["3"], {}, {"LOW": 1}, [f1])
            store.save_scan("scan2", "a.test", "a.test", "https://a.test", "done", ["3", "9"], {}, {"CRITICAL": 1, "LOW": 1}, [f1, f2])

            trends = store.get_trends("a.test")
            self.assertEqual(len(trends), 2)
            self.assertGreater(trends[1]["risk_score"], trends[0]["risk_score"])

            # Triage suppresses f1
            store.set_triage(f1["fingerprint"], "false_positive", note="expected", target="a.test")
            active, sup = apply_suppressions([dict(f1), dict(f2)], triage_map=store.get_triage_map())
            self.assertEqual(len(active), 1)
            self.assertEqual(len(sup), 1)

            # Monitor diff alert triggers generic webhook on new CRITICAL finding
            AdvancedMockHandler.webhook_received = []
            notifier = Notifier(channels=["webhook"], generic_webhook=f"{self.target_url}/webhook-sink")
            os.environ["WEBSENTINEL_WEBHOOK_URL"] = f"{self.target_url}/webhook-sink"
            try:
                delta = evaluate_and_alert_diff(store, "a.test", "scan2", [f1, f2], notify_channels=["webhook"])
            finally:
                os.environ.pop("WEBSENTINEL_WEBHOOK_URL", None)
            self.assertEqual(delta["summary"]["new"], 1)
            self.assertEqual(len(AdvancedMockHandler.webhook_received), 1)
            self.assertEqual(AdvancedMockHandler.webhook_received[0]["event"], "monitor_diff_alert")

            # Config & ignore profile loaders
            cfg_path = os.path.join(td, "profile.json")
            ign_path = os.path.join(td, "ignore.json")
            with open(cfg_path, "w") as fh:
                json.dump({"threads": 10, "exclude": ["/logout"]}, fh)
            with open(ign_path, "w") as fh:
                json.dump({"ignore": [{"title": "*Headers*", "reason": "handled by CDN"}]}, fh)
            self.assertEqual(load_config_profile(cfg_path)["threads"], 10)
            rules = load_ignore_rules(ign_path)
            rep = Reporter("a.test", ignore_rules=rules)
            rep.add_result("Security Headers & Tech", {"missing_headers_count": 1, "headers_audit": {"HSTS": "MISSING"}, "final_url": "https://a.test"})
            self.assertEqual(rep.extract_security_findings(), [])

    def test_webui_auth_triage_schedules_templates_and_sse(self):
        # Auth required on /api/meta
        r, _ = self._req("GET", "/api/meta")
        self.assertEqual(r.status, 401)

        r, raw = self._req("GET", "/api/meta", token=self.token)
        self.assertEqual(r.status, 200)
        self.assertTrue(json.loads(raw)["auth_required"])

        # Triage API
        r, raw = self._req("POST", "/api/triage", body={"fingerprint": "deadbeef12345678", "status": "accepted_risk", "note": "ok"}, token=self.token)
        self.assertEqual(r.status, 200)
        r, raw = self._req("GET", "/api/triage", token=self.token)
        self.assertIn("deadbeef12345678", json.loads(raw)["triage"])

        # Schedules API (create, list, delete)
        r, raw = self._req("POST", "/api/schedules", body={
            "target": self.target_url, "modules": ["3"], "interval_minutes": 30, "authorized": True,
        }, token=self.token)
        self.assertEqual(r.status, 201)
        sid = json.loads(raw)["id"]

        r, raw = self._req("GET", "/api/schedules", token=self.token)
        self.assertTrue(any(s["id"] == sid for s in json.loads(raw)["schedules"]))

        r, _ = self._req("DELETE", f"/api/schedules/{sid}", token=self.token)
        self.assertEqual(r.status, 200)

        # Custom template validate & save
        custom_tpl = {
            "id": "unit_custom_step",
            "name": "Unit Custom Rule",
            "severity": "LOW",
            "category": "Test",
            "request": {"method": "GET", "path": "/step1"},
            "matchers": [{"type": "status", "values": [200]}],
        }
        r, raw = self._req("POST", "/api/templates/validate", body=custom_tpl, token=self.token)
        self.assertTrue(json.loads(raw)["valid"])
        r, raw = self._req("POST", "/api/templates", body=custom_tpl, token=self.token)
        self.assertEqual(r.status, 201)

        # SSE streaming on a quick scan job
        r, raw = self._req("POST", "/api/jobs", body={
            "target": self.target_url, "modules": ["3"], "threads": 2, "timeout": 3, "format": "none", "authorized": True,
        }, token=self.token)
        self.assertEqual(r.status, 201)
        jid = json.loads(raw)["id"]

        r, raw = self._req("GET", f"/api/jobs/{jid}/stream?token={self.token}")
        self.assertEqual(r.status, 200)
        self.assertIn("text/event-stream", r.getheader("Content-Type"))
        text = raw.decode("utf-8", errors="ignore")
        self.assertIn("event: update", text)
        self.assertIn("event: done", text)

        # History & Trends persisted in SQLite
        r, raw = self._req("GET", "/api/history", token=self.token)
        self.assertTrue(any(s["id"] == jid for s in json.loads(raw)["scans"]))
        r, raw = self._req("GET", "/api/trends", token=self.token)
        self.assertGreaterEqual(len(json.loads(raw)["points"]), 1)


if __name__ == "__main__":
    unittest.main()
