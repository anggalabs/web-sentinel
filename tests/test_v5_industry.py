"""
Comprehensive offline tests for Web-Sentinel v5.0 Industry-Grade features:
- Hybrid Capabilities & Plugin SDK (discover, execute, error isolation)
- HTTP Client PoC curl reproducer (redacting auth headers) & HTTP/2 graceful fallback
- SQLite Checkpoint & Resume (save, restore correlated state, skip completed modules)
- Pure-Python YAML parser (yaml_lite) + Nuclei-style YAML Template Engine v3 + 60+ bundled templates + updater
- Declarative Auth Profile Engine (json_login macro + cookie/token extraction + verify)
- Module 12: JWT Hygiene Auditor + Access-Control Differential Replay
- GraphQL Deep Audit (introspection, field suggestions, batching) & OpenAPI security coverage
- Optional SPA Crawler Adapter (graceful fallback + mocked Playwright capture + DOM sink hygiene)
- Enterprise Compliance Reporting (OWASP API/ASVS/CVSS, PoC curl, JUnit XML, CSV formula-injection safe)
- Web Dashboard v3 APIs (/api/meta capabilities/12 modules, YAML template validate/save, checkpoints/resume, JUnit/CSV download)
"""

import os
import io
import sys
import csv
import json
import base64
import zipfile
import tempfile
import threading
import unittest
import http.client
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.capabilities import detect_capabilities, format_capabilities_summary
from core.plugin_loader import discover_plugins, execute_plugin
from core.http_client import PersistentSession, build_curl_reproducer
from core.storage import SentinelStore
from core.checkpoint import save_scan_checkpoint, restore_context_state, clear_scan_checkpoint
from core.yaml_lite import loads_yaml_lite, load_yaml_text
from core.auth import authenticate_session
from core.reporter import Reporter, csv_safe
from core.knowledge import enrich_finding
from modules.templates_scanner import (
    parse_template_text, validate_template, load_templates, evaluate_template, update_templates_from_source,
)
from modules.auth_audit import audit_jwt_token, run_auth_audit
from modules.api_audit import parse_openapi_spec, run_api_discovery
from modules.spa_crawler import scan_dom_sinks, run_spa_crawler
from webui.server import create_server
import sentinel


def _make_jwt(header: dict, payload: dict) -> str:
    b64 = lambda obj: base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")
    return f"{b64(header)}.{b64(payload)}.fakesig1234567890"


class IndustryV5MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    zip_archive_bytes = b""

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
        path = urlparse(self.path).path
        auth = self.headers.get("Authorization", "")

        if path == "/api/me":
            if auth == "Bearer mock-session-jwt":
                self._send(200, json.dumps({"user": "alice", "role": "admin"}), {"Content-Type": "application/json"})
            else:
                self._send(401, json.dumps({"error": "unauthorized"}), {"Content-Type": "application/json"})
            return

        if path == "/api/admin/export":
            # Broken access control: returns identical sensitive JSON even when unauthenticated!
            self._send(
                200,
                json.dumps({"records": [{"id": 1, "email": "alice@example.test"}, {"id": 2, "email": "bob@example.test"}]}),
                {"Content-Type": "application/json"},
            )
            return

        if path == "/openapi.json":
            spec = {
                "openapi": "3.0.1",
                "info": {"title": "V5 API", "version": "2.0"},
                "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
                "paths": {
                    "/api/items": {
                        "delete": {
                            "summary": "Delete item without declared security",
                        }
                    },
                    "/api/protected": {
                        "post": {
                            "security": [{"bearerAuth": []}],
                        }
                    },
                },
            }
            self._send(200, json.dumps(spec), {"Content-Type": "application/json"})
            return

        if path == "/terraform.tfstate":
            self._send(200, json.dumps({"terraform_version": "1.7.0", "resources": []}), {"Content-Type": "application/json"})
            return

        if path == "/templates-bundle.zip":
            self._send(200, IndustryV5MockHandler.zip_archive_bytes, {"Content-Type": "application/zip"})
            return

        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        path = urlparse(self.path).path

        if path == "/api/login":
            data = json.loads(raw or "{}")
            if data.get("username") == "alice" and data.get("password") == "pass":
                self._send(
                    200,
                    json.dumps({"data": {"access_token": "mock-session-jwt"}}),
                    {"Content-Type": "application/json", "Set-Cookie": "ws_sess=ok123; Path=/"},
                )
            else:
                self._send(401, '{"error":"invalid"}', {"Content-Type": "application/json"})
            return

        if path == "/graphql":
            parsed = json.loads(raw or "{}")
            if isinstance(parsed, list):
                # Batching enabled
                self._send(200, json.dumps([{"data": {"__typename": "Query"}}, {"data": {"__typename": "Query"}}]),
                           {"Content-Type": "application/json"})
                return
            q = parsed.get("query", "")
            if "__schema" in q:
                self._send(200, json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}, "types": [{"name": "User"}, {"name": "Order"}]}}}),
                           {"Content-Type": "application/json"})
                return
            if "__ws_nonexistent_field_probe" in q:
                self._send(200, json.dumps({"errors": [{"message": 'Cannot query field "__ws_nonexistent_field_probe". Did you mean "users"?'}]}),
                           {"Content-Type": "application/json"})
                return

        self._send(404, "Not found")


class CapabilitiesPluginsAndCheckpointTests(unittest.TestCase):
    def test_capabilities_and_curl_reproducer(self):
        caps = detect_capabilities()
        self.assertTrue(caps["core_stdlib"])
        self.assertIn("YAML=", format_capabilities_summary(caps))

        cmd = build_curl_reproducer(
            "POST",
            "https://api.example.com/v1/test",
            headers={"Authorization": "Bearer supersecret", "Cookie": "sid=999", "Content-Type": "application/json"},
            body='{"a":1}',
        )
        self.assertIn("-X POST", cmd)
        self.assertNotIn("supersecret", cmd)
        self.assertNotIn("sid=999", cmd)
        self.assertIn("<REDACTED>", cmd)
        self.assertIn("--data-raw", cmd)

    def test_plugin_sdk_discover_execute_and_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            good_path = os.path.join(td, "custom_ok.py")
            bad_path = os.path.join(td, "custom_err.py")
            with open(good_path, "w", encoding="utf-8") as fh:
                fh.write(
                    "from core.plugin_loader import AuditPlugin\n"
                    "class DemoAudit(AuditPlugin):\n"
                    "    id = 'demo_audit'\n"
                    "    name = 'Demo Audit'\n"
                    "    def run(self, ctx):\n"
                    "        return {'findings': [{'name': 'Plugin Hit', 'severity': 'MEDIUM', 'url': ctx.url, 'evidence': 'ok'}]}\n"
                )
            with open(bad_path, "w", encoding="utf-8") as fh:
                fh.write(
                    "from core.plugin_loader import AuditPlugin\n"
                    "class BrokenAudit(AuditPlugin):\n"
                    "    id = 'broken_audit'\n"
                    "    name = 'Broken Audit'\n"
                    "    def run(self, ctx):\n"
                    "        raise RuntimeError('boom')\n"
                )

            plugins = discover_plugins(td)
            self.assertEqual([p.id for p in plugins], ["broken_audit", "demo_audit"])
            ctx = sentinel.ScanContext(domain="example.com", url="https://example.com", reporter=Reporter("example.com"))
            for p in plugins:
                execute_plugin(p, ctx)
            findings = ctx.reporter.extract_security_findings()
            self.assertTrue(any(f["title"] == "Plugin Hit" and f["module"] == "Plugin: Demo Audit" for f in findings))

    def test_checkpoint_save_restore_and_clear(self):
        with tempfile.TemporaryDirectory() as td:
            store = SentinelStore(os.path.join(td, "ckpt.db"))
            ctx1 = sentinel.ScanContext(domain="a.test", url="https://a.test", reporter=Reporter("a.test"))
            ctx1.detected_tech = ["Nginx", "PHP"]
            ctx1.discovered_params = ["id", "q"]
            ctx1.reporter.add_result("Security Headers & Tech", {"missing_headers_count": 1, "headers_audit": {"HSTS": "MISSING"}})

            save_scan_checkpoint(store, "abc123def456", "a.test", ctx1, ["3", "4", "7"], ["3"])
            loaded = store.load_checkpoint("abc123def456")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["completed_modules"], ["3"])

            ctx2 = sentinel.ScanContext(domain="a.test", url="https://a.test", reporter=Reporter("a.test"))
            restore_context_state(ctx2, loaded["state"])
            self.assertEqual(ctx2.detected_tech, ["Nginx", "PHP"])
            self.assertEqual(ctx2.discovered_params, ["id", "q"])
            self.assertIn("Security Headers & Tech", ctx2.reporter.report_data["modules"])

            clear_scan_checkpoint(store, "abc123def456")
            self.assertIsNone(store.load_checkpoint("abc123def456"))


class YamlTemplatesAuthApiAndSpaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Build a valid + invalid template ZIP bundle in memory for --update-templates test
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(
                "bundle/good_rule.yaml",
                "id: remote_good_rule\ninfo:\n  name: Remote Rule\n  severity: low\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/terraform.tfstate'\n    matchers:\n      - type: status\n        status: [200]\n",
            )
            zf.writestr("bundle/bad_rule.yaml", "id: broken_no_matchers\ninfo:\n  name: Bad\n")
        IndustryV5MockHandler.zip_archive_bytes = buf.getvalue()

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), IndustryV5MockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_yaml_lite_nuclei_normalization_and_60_templates(self):
        yaml_src = """
id: nuclei_demo_tfstate
info:
  name: Terraform State Check
  severity: critical
  tags: cloud,terraform
  classification:
    cwe-id: CWE-200
http:
  - method: GET
    path:
      - "{{BaseURL}}/terraform.tfstate"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        words:
          - '"terraform_version"'
          - '"resources"'
        condition: and
"""
        parsed = loads_yaml_lite(yaml_src)
        self.assertEqual(parsed["id"], "nuclei_demo_tfstate")
        norm = parse_template_text(yaml_src, "demo.yaml")
        ok, errs = validate_template(norm)
        self.assertTrue(ok, errs)
        self.assertEqual(norm["cwe"], "CWE-200")

        with PersistentSession(http2=True) as sess:  # also exercises http2 graceful fallback
            hit = evaluate_template(sess, self.base_url, norm)
        self.assertIsNotNone(hit)
        self.assertIn("curl ", hit["poc_curl"])

        # All bundled templates (>= 60 JSON + YAML) must validate cleanly
        bundled = load_templates()
        self.assertGreaterEqual(len(bundled), 60)
        for t in bundled:
            valid, t_errs = validate_template(t)
            self.assertTrue(valid, f"{t.get('id')}: {t_errs}")

        # Template updater downloads zip, installs valid & rejects invalid
        with tempfile.TemporaryDirectory() as td:
            upd = update_templates_from_source(f"{self.base_url}/templates-bundle.zip", dest_dir=td)
            self.assertEqual(upd["installed"], 1)
            self.assertEqual(upd["rejected"], 1)

    def test_auth_login_macro_jwt_and_access_control_diff(self):
        # 1. JWT passive hygiene checks
        weak_jwt = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "1", "password": "plain"})
        jwt_findings = audit_jwt_token(weak_jwt, source="Header:Authorization")
        titles = [f["name"] for f in jwt_findings]
        self.assertTrue(any("none" in t.lower() for t in titles), titles)
        self.assertTrue(any("expiration" in t.lower() for t in titles), titles)
        self.assertTrue(any("sensitive data" in t.lower() for t in titles), titles)

        # 2. JSON login macro + verify + differential access-control replay
        profile = {
            "type": "json_login",
            "login_url": "/api/login",
            "payload": {"username": "alice", "password": "pass"},
            "token_json_path": "data.access_token",
            "verify_url": "/api/me",
            "verify_indicator": "alice",
        }
        with PersistentSession() as sess:
            auth_res = authenticate_session(sess, profile, self.base_url)
            self.assertTrue(auth_res["authenticated"])
            self.assertEqual(sess.default_headers.get("Authorization"), "Bearer mock-session-jwt")

            audit_res = run_auth_audit(
                self.base_url,
                primary_session=sess,
                candidate_urls=[f"{self.base_url}/api/me", f"{self.base_url}/api/admin/export"],
                observed_tokens=[{"token": weak_jwt, "source": "TestToken"}],
            )
            # /api/me properly returns 401 unauth -> NOT flagged; /api/admin/export returns 200 identical -> FLAGGED!
            bac_urls = [f.get("url") for f in audit_res["findings"] if "Broken Access Control" in f["name"]]
            self.assertTrue(any("/api/admin/export" in u for u in bac_urls), bac_urls)
            self.assertFalse(any("/api/me" in u for u in bac_urls), bac_urls)

    def test_graphql_deep_audit_and_openapi_security_coverage(self):
        res = run_api_discovery(self.base_url)
        self.assertEqual(len(res["specs_found"]), 1)
        self.assertEqual(len(res["graphql_endpoints"]), 1)
        gql = res["graphql_endpoints"][0]
        self.assertTrue(gql["introspection"])
        self.assertTrue(gql["field_suggestions"])
        self.assertTrue(gql["batching"])
        finding_names = [f["name"] for f in res["findings"]]
        self.assertIn("OpenAPI Write Operations Missing Security Scheme", finding_names)
        self.assertIn("GraphQL Introspection Enabled (POST)", finding_names)
        self.assertIn("GraphQL Field Suggestion Schema Disclosure", finding_names)
        self.assertIn("GraphQL Query Batching Enabled", finding_names)

    def test_spa_crawler_dom_sinks_and_mocked_capture(self):
        sinks = scan_dom_sinks("el.innerHTML = location.search; eval(location.hash);", source="https://app.test/main.js")
        self.assertEqual(len(sinks), 2)

        def fake_browser(url, limit, headers, proxy, timeout):
            return {
                "pages": [{"url": url, "html": "<script>document.write(location.href)</script>", "links": ["/dashboard"]}],
                "requests": [{"url": f"{url}/api/v1/profile", "method": "POST", "post_data": '{"bio":"hello"}'}],
            }

        res = run_spa_crawler("https://app.test", browser_runner=fake_browser)
        self.assertTrue(res["available"])
        self.assertEqual(res["pages_rendered"], 1)
        self.assertEqual(len(res["api_vectors"]), 1)
        self.assertEqual(res["api_vectors"][0]["param"], "bio")
        self.assertEqual(len(res["findings"]), 1)


class ComplianceReportingAndWebUiV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = ThreadingHTTPServer(("127.0.0.1", 0), IndustryV5MockHandler)
        cls.target_url = f"http://127.0.0.1:{cls.target.server_address[1]}"
        threading.Thread(target=cls.target.serve_forever, daemon=True).start()

        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.httpd = create_server("127.0.0.1", 0, cls.tmpdir.name, start_scheduler=False)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.target.shutdown()
        cls.target.server_close()
        cls.tmpdir.cleanup()

    def _req(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": f"127.0.0.1:{self.port}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
            hdrs["Origin"] = f"http://127.0.0.1:{self.port}"
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp, raw

    def test_compliance_enrichment_junit_xml_and_csv_safety(self):
        f = enrich_finding({"title": "Potential Broken Access Control", "module": "Auth", "severity": "HIGH", "detail": "x"})
        self.assertEqual(f["cwe"], "CWE-284")
        self.assertEqual(f["asvs"], "V4.1.1")
        self.assertIn("API1:2023", f["owasp_api"])
        self.assertGreaterEqual(f["cvss_score"], 7.0)
        self.assertEqual(csv_safe("=CMD()"), "'=CMD()")

        with tempfile.TemporaryDirectory() as td:
            rep = Reporter("corp.example")
            rep.add_result("Authentication & Access Control", {
                "findings": [{
                    "name": "=MaliciousFormulaTitle",
                    "severity": "HIGH",
                    "url": "https://corp.example/api/admin",
                    "evidence": "Broken Access Control exposed",
                    "poc_curl": "curl -i -sS -k 'https://corp.example/api/admin'",
                }]
            })
            junit_path = rep.save_junit(output_dir=td)
            csv_path = rep.save_csv(output_dir=td)
            html_path = rep.save_html(output_dir=td)

            # Verify valid JUnit XML
            root = ET.parse(junit_path).getroot()
            self.assertEqual(root.tag, "testsuite")
            self.assertEqual(root.attrib["failures"], "1")

            # Verify CSV formula neutralization & PoC presence
            with open(csv_path, encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            self.assertEqual(len(rows), 1)
            self.assertTrue(rows[0]["title"].startswith("'="))
            self.assertIn("curl ", rows[0]["poc_curl"])

            # Verify Compliance Scorecard & PoC in HTML
            with open(html_path, encoding="utf-8") as fh:
                html_doc = fh.read()
            self.assertIn("Compliance Scorecard", html_doc)
            self.assertIn("PoC (curl)", html_doc)

    def test_webui_v3_capabilities_yaml_playground_and_checkpoint_resume(self):
        r, raw = self._req("GET", "/api/meta")
        self.assertEqual(r.status, 200)
        meta = json.loads(raw)
        self.assertIn("capabilities", meta)
        self.assertEqual(len(meta["modules"]), 12)

        # Validate & save YAML template via Template Playground API
        yaml_tpl = "id: ui_yaml_rule\ninfo:\n  name: UI YAML Rule\n  severity: medium\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/terraform.tfstate'\n    matchers:\n      - type: status\n        status: [200]\n"
        r, raw = self._req("POST", "/api/templates/validate", body={"raw": yaml_tpl})
        self.assertEqual(r.status, 200)
        self.assertTrue(json.loads(raw)["valid"])

        r, raw = self._req("POST", "/api/templates", body={"raw": yaml_tpl})
        self.assertEqual(r.status, 201)
        self.assertEqual(json.loads(raw)["saved"], "ui_yaml_rule.yaml")

        # Seed a checkpoint in SQLite and resume it via API
        self.httpd.store.save_checkpoint(
            "aabbccddeeff", self.target_url, "127.0.0.1", self.target_url,
            planned_modules=["3", "10"], completed_modules=["3"],
            state={"correlated": {}, "report_modules": {"Security Headers & Tech": {"missing_headers_count": 0}}},
        )
        r, raw = self._req("GET", "/api/checkpoints")
        self.assertTrue(any(c["scan_id"] == "aabbccddeeff" for c in json.loads(raw)["checkpoints"]))

        r, raw = self._req("POST", "/api/checkpoints/aabbccddeeff/resume", body={})
        self.assertEqual(r.status, 201)
        job_id = json.loads(raw)["id"]
        self.assertEqual(job_id, "aabbccddeeff")
        # Wait for resumed job to finish cleanly before tearDownClass deletes tmpdir
        import time as _t
        deadline = _t.time() + 15
        while _t.time() < deadline:
            _, jraw = self._req("GET", f"/api/jobs/{job_id}")
            if json.loads(jraw)["status"] in ("done", "cancelled", "error"):
                break
            _t.sleep(0.1)


if __name__ == "__main__":
    unittest.main()
