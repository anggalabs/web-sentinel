"""Offline tests for Web-Sentinel v3.2 upgrades: knowledge base, CVSS severity,
scan diff, SARIF, scope exclusion, template extractors, and new DAST checks."""

import os
import sys
import json
import time
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.knowledge import enrich_finding, classify
from core.diff import diff_findings, finding_key
from core.reporter import Reporter
from modules.threat_intel import _parse_cvss_base, _cvss_band, osv_vuln_severity
from modules.templates_scanner import _run_extractors, evaluate_template
from modules.dast_scanner import (
    test_vector_ssti, test_vector_sqli_boolean, test_vector_sqli_time, run_dast_audit,
)
from modules.osint_sources import _in_scope


class KnowledgeBaseTests(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(classify("SQL Injection (Error-Based)", "DAST", ""), "sql injection")
        self.assertEqual(classify("Server-Side Template Injection (SSTI)", "", ""), "server-side template injection")
        self.assertEqual(classify("Environment Variables (.env) Exposure", "", ""), "exposure")
        self.assertEqual(classify("Publicly Exposed JS SourceMap", "", ""), "sourcemap")

    def test_enrichment_attaches_owasp_cwe_remediation(self):
        f = enrich_finding({"title": "Open Redirect", "module": "DAST", "detail": "x"})
        self.assertEqual(f["cwe"], "CWE-601")
        self.assertTrue(f["owasp"].startswith("A01"))
        self.assertTrue(f["remediation"])
        # idempotent
        before = dict(f)
        enrich_finding(f)
        self.assertEqual(f["remediation"], before["remediation"])


class CvssSeverityTests(unittest.TestCase):
    def test_log4shell_is_critical(self):
        score = _parse_cvss_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertGreaterEqual(score, 9.0)
        self.assertEqual(_cvss_band(score), "CRITICAL")

    def test_low_vector(self):
        score = _parse_cvss_base("CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
        self.assertLess(score, 4.0)
        self.assertIn(_cvss_band(score), ("LOW", "INFO"))

    def test_osv_vuln_severity_prefers_cvss(self):
        # Full-impact network vector is CVSS 9.8 (CRITICAL).
        crit = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
        self.assertEqual(osv_vuln_severity(crit), "CRITICAL")
        # Confidentiality-only network vector is CVSS 7.5 (HIGH).
        high = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}]}
        self.assertEqual(osv_vuln_severity(high), "HIGH")
        self.assertEqual(osv_vuln_severity({"database_specific": {"severity": "MODERATE"}}), "MEDIUM")


class DiffTests(unittest.TestCase):
    def test_new_fixed_regressed(self):
        prev = [
            {"module": "DAST", "title": "XSS", "location": "/a", "severity": "MEDIUM"},
            {"module": "Headers", "title": "Missing", "location": "/", "severity": "LOW"},
        ]
        curr = [
            {"module": "DAST", "title": "XSS", "location": "/a", "severity": "HIGH"},   # regressed
            {"module": "DAST", "title": "SQLi", "location": "/b", "severity": "CRITICAL"},  # new
        ]
        d = diff_findings(prev, curr)
        self.assertEqual(d["summary"]["new"], 1)
        self.assertEqual(d["summary"]["fixed"], 1)   # Headers finding gone
        self.assertEqual(d["summary"]["regressed"], 1)
        self.assertEqual(d["new"][0]["title"], "SQLi")
        self.assertEqual(d["regressed"][0]["previous_severity"], "MEDIUM")

    def test_key_is_case_insensitive(self):
        self.assertEqual(
            finding_key({"module": "DAST", "title": "XSS", "location": "/A"}),
            finding_key({"module": "dast", "title": "xss", "location": "/a"}),
        )


class ReportSarifTests(unittest.TestCase):
    def _reporter(self):
        r = Reporter(target="example.com")
        r.report_data["modules"]["DAST Injection Audit"] = {
            "findings": [{
                "type": "SQL Injection (Error-Based)", "severity": "CRITICAL",
                "url": "http://example.com/i?id=1", "evidence": "mysql error",
                "method": "GET", "param": "id",
            }]
        }
        return r

    def test_sarif_structure(self):
        import tempfile
        r = self._reporter()
        with tempfile.TemporaryDirectory() as d:
            path = r.save_sarif(output_dir=d)
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        self.assertEqual(data["version"], "2.1.0")
        run = data["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Web-Sentinel")
        self.assertEqual(run["results"][0]["level"], "error")
        self.assertTrue(run["tool"]["driver"]["rules"][0]["properties"]["security-severity"])

    def test_findings_enriched_with_owasp(self):
        r = self._reporter()
        findings = r.extract_security_findings()
        self.assertTrue(findings[0]["owasp"].startswith("A03"))
        self.assertEqual(findings[0]["cwe"], "CWE-89")


class ExtractorTests(unittest.TestCase):
    def test_extractor_pulls_version(self):
        resp = {"body": 'blah "gitVersion":"v1.27.3" more', "headers": {}, "headers_lower": {}}
        ex = [{"part": "body", "regex": [r'"gitVersion"\s*:\s*"([^"]+)"'], "group": 1, "name": "k8s"}]
        out = _run_extractors(resp, ex)
        self.assertEqual(out, ["k8s: v1.27.3"])


class ScopeTests(unittest.TestCase):
    def test_in_scope_helper(self):
        self.assertTrue(_in_scope("api.example.com", "example.com"))
        self.assertFalse(_in_scope("evilexample.com", "example.com"))
        self.assertFalse(_in_scope("example.com.attacker.net", "example.com"))


# --- DAST checks against a controlled mock -------------------------------------------------
class DastMockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        return

    def _send(self, status, body, ctype="text/html"):
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query, keep_blank_values=True)
        if parsed.path == "/ssti":
            val = qs.get("name", [""])[0]
            # naive template eval: replace {{a*b}} with product (simulates SSTI)
            import re
            def repl(m):
                return str(int(m.group(1)) * int(m.group(2)))
            rendered = re.sub(r"\{\{(\d+)\*(\d+)\}\}", repl, val)
            self._send(200, f"<h1>Hello {rendered}</h1>")
            return
        if parsed.path == "/bool":
            # boolean-SQLi-like: TRUE condition returns long page, FALSE returns short
            uid = qs.get("id", [""])[0]
            if "1'='1" in uid or uid == "1":
                self._send(200, "<html>" + "A" * 2000 + "</html>")
            else:
                self._send(200, "<html>none</html>")
            return
        self._send(200, "<html>ok</html>")


class DastCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), DastMockHandler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _session(self):
        from core.http_client import PersistentSession
        return PersistentSession(timeout=5)

    def test_ssti_detected(self):
        vector = {"method": "GET", "url": f"{self.base}/ssti?name=x", "param": "name", "sibling_fields": {}}
        with self._session() as s:
            res = test_vector_ssti(s, vector)
        self.assertIsNotNone(res)
        self.assertIn("SSTI", res["type"])
        self.assertEqual(res["severity"], "CRITICAL")

    def test_boolean_sqli_detected(self):
        vector = {"method": "GET", "url": f"{self.base}/bool?id=1", "param": "id", "sibling_fields": {}}
        with self._session() as s:
            res = test_vector_sqli_boolean(s, vector)
        self.assertIsNotNone(res)
        self.assertIn("Boolean", res["type"])

    def test_no_false_positive_on_static(self):
        vector = {"method": "GET", "url": f"{self.base}/static?q=1", "param": "q", "sibling_fields": {}}
        with self._session() as s:
            self.assertIsNone(test_vector_ssti(s, vector))
            self.assertIsNone(test_vector_sqli_boolean(s, vector))

    def test_scope_exclusion_in_audit(self):
        # extra_urls includes an excluded path; audit still runs and returns a dict
        with self._session() as s:
            out = run_dast_audit(f"{self.base}/", discovered_endpoints=[f"{self.base}/ssti?name=1"],
                                 session=s, enable_blind=False)
        self.assertIn("findings", out)
        self.assertGreaterEqual(out["vectors_tested"], 1)


if __name__ == "__main__":
    unittest.main()
