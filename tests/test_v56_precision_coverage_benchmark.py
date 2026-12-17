"""
Tests for Fase 1 (v5.6.0):
- Dynamic Baseline Diffing Engine (core/baseline.py, param_miner, auth_audit)
- WAF / Rate-Limit / Scan Coverage Monitor (core/coverage.py, http_client, async_http, CLI/HTML/MD/CI)
- Strict Confidence Normalization & Root-Cause Grouping (core/reporter.py)
- Offline Scientific Accuracy Benchmark Harness (benchmarks/accuracy_benchmark.py)
"""

import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from benchmarks.accuracy_benchmark import main as benchmark_main, run_accuracy_benchmark
from core.async_http import run_async_batch
from core.baseline import (
    build_baseline_from_responses,
    is_meaningful_diff,
    normalize_dynamic_body,
)
from core.coverage import assess_scan_coverage, is_waf_block_response
from core.http_client import HttpTelemetry, PersistentSession
from core.reporter import Reporter, group_root_cause_findings, normalize_confidence
from core.ui import configure_ui, print_audit_summary
from modules.auth_audit import _responses_match_protected
from modules.param_miner import mine_parameters


class _VolatileAndWafHandler(BaseHTTPRequestHandler):
    _seq = 0
    _lock = threading.Lock()

    def log_message(self, format, *args):
        return

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8", headers: dict = None):
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        cls = type(self)
        with cls._lock:
            cls._seq += 1
            n = cls._seq

        if parsed.path == "/volatile":
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            uid = str(uuid.uuid4())
            csrf = uuid.uuid4().hex + uuid.uuid4().hex[:8]
            body = (
                "<html><body><h1>Feed</h1>\n"
                f"<p>Time: {ts}</p>\n"
                f"<p>Req: {uid}</p>\n"
                f"<p>Rendered in {10 + (n * 13) % 70}ms</p>\n"
                f"<input type='hidden' name='csrf_token' value='{csrf}'>\n"
                "</body></html>"
            )
            self._send(200, body)
            return

        if parsed.path == "/real":
            if "debug" in qs:
                self._send(200, f"<html><body>Debug enabled: {qs['debug'][0]}</body></html>")
            else:
                self._send(200, "<html><body>OK</body></html>")
            return

        if parsed.path == "/waf":
            self._send(
                403,
                "<html><title>Attention Required! | Cloudflare</title><body>Sorry, you have been blocked.</body></html>",
                headers={"Server": "cloudflare", "CF-Mitigated": "challenge"},
            )
            return

        self._send(404, "Not found", "text/plain")


class TestDynamicBaselineDiffing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _VolatileAndWafHandler)
        cls.srv.daemon_threads = True
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_normalize_dynamic_body_masks_all_churn_tokens(self):
        s1 = (
            '{"request_id":"req-abc123","timestamp":1730000100,"elapsed_ms":14.2,'
            '"ts":"2026-12-10T02:59:41.123Z","id":"550e8400-e29b-41d4-a716-446655440000"}\n'
            '<input name="csrf_token" value="aaaa1111bbbb2222cccc3333">\n'
            '<script nonce="n111222333"></script>\n'
            'hash=0123456789abcdef0123456789abcdef'
        )
        s2 = (
            '{"request_id":"req-xyz999","timestamp":1730000999,"elapsed_ms":89.7,'
            '"ts":"2026-12-10T03:15:02.987Z","id":"660e8400-e29b-41d4-a716-446655449999"}\n'
            '<input name="csrf_token" value="zzzz9999yyyy8888xxxx7777">\n'
            '<script nonce="n999888777"></script>\n'
            'hash=fedcba9876543210fedcba9876543210'
        )
        self.assertEqual(normalize_dynamic_body(s1), normalize_dynamic_body(s2))

    def test_baseline_absorbs_volatile_page_and_detects_real_diff(self):
        r1 = {"status": 200, "body": "<h1>Portal</h1>\n<p>Rendered in 14ms</p>\n<p>Quote: Alpha</p>\n"}
        r2 = {"status": 200, "body": "<h1>Portal</h1>\n<p>Rendered in 79ms</p>\n<p>Quote: Beta!</p>\n"}
        base = build_baseline_from_responses([r1, r2], url="http://example.test/")
        self.assertTrue(base["ok"])
        self.assertTrue(base["is_volatile"])

        # Routine volatile hit -> NOT changed
        r_jitter = {"status": 200, "body": "<h1>Portal</h1>\n<p>Rendered in 42ms</p>\n<p>Quote: Gamma</p>\n"}
        d_jitter = is_meaningful_diff(base, r_jitter, min_extra_bytes=48)
        self.assertFalse(d_jitter["changed"])

        # Genuine structural addition -> changed with evidence snippet
        r_real = {
            "status": 200,
            "body": (
                "<h1>Portal</h1>\n<p>Rendered in 42ms</p>\n"
                "<section class='debug'>INTERNAL STACK TRACE: config_mode=debug user_role=admin</section>\n"
            ),
        }
        d_real = is_meaningful_diff(base, r_real, min_extra_bytes=48)
        self.assertTrue(d_real["changed"])
        self.assertIn("INTERNAL STACK TRACE", d_real["evidence_snippet"])

        # Reflected canary marker -> immediate marker-reflected
        r_mark = {"status": 200, "body": "<h1>Portal</h1>\n<div>Echo wsmine12345</div>\n"}
        d_mark = is_meaningful_diff(base, r_mark, probe_marker="wsmine12345")
        self.assertTrue(d_mark["changed"])
        self.assertEqual(d_mark["reason"], "marker-reflected")
        self.assertIn("wsmine12345", d_mark["evidence_snippet"])

    def test_param_miner_zero_fp_on_volatile_endpoint_and_catches_real_param(self):
        with contextlib.redirect_stdout(io.StringIO()):
            with PersistentSession(timeout=5.0) as sess:
                res_vol = mine_parameters(
                    f"{self.url}/volatile",
                    candidates=["id", "debug", "page", "sort", "filter", "mode"],
                    session=sess,
                    threads=3,
                )
                res_real = mine_parameters(
                    f"{self.url}/real",
                    candidates=["id", "debug", "page", "sort"],
                    session=sess,
                    threads=3,
                )
        self.assertEqual(res_vol["discovered_count"], 0)
        self.assertTrue(res_vol["baseline_volatile"])
        self.assertEqual(res_real["parameters"], ["debug"])

    def test_auth_audit_body_signature_normalizes_dynamic_tokens(self):
        b1 = json.dumps({
            "user": "alice",
            "role": "admin",
            "request_id": "11111111-1111-1111-1111-111111111111",
            "server_time": "2026-12-10T01:00:00Z",
        })
        b2 = json.dumps({
            "user": "alice",
            "role": "admin",
            "request_id": "99999999-9999-9999-9999-999999999999",
            "server_time": "2026-12-10T02:45:19Z",
        })
        matched, sim = _responses_match_protected(b1, b2)
        self.assertTrue(matched)
        self.assertGreaterEqual(sim, 0.99)


class TestWafAndScanCoverageMonitor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), _VolatileAndWafHandler)
        cls.srv.daemon_threads = True
        cls.url = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        cls.thread = threading.Thread(target=cls.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def test_is_waf_block_response_distinguishes_waf_from_plain_403(self):
        self.assertTrue(is_waf_block_response(403, {"server": "cloudflare", "cf-mitigated": "challenge"}, "Blocked"))
        self.assertTrue(is_waf_block_response(403, {}, "Access Denied - Reference #18.a1b2c3.1700000000.1234"))
        self.assertTrue(is_waf_block_response(403, {}, "Generated by cloudfront (CloudFront) Request blocked"))
        self.assertTrue(is_waf_block_response(406, {}, "Not Acceptable! An appropriate representation Mod_Security"))
        # Plain application authorization 403 & normal 200 must NOT falsely count as WAF blocks
        self.assertFalse(is_waf_block_response(403, {"server": "nginx"}, '{"error":"Forbidden: admin only"}'))
        self.assertFalse(is_waf_block_response(200, {"server": "cloudflare"}, "Attention Required! | Cloudflare"))
        self.assertFalse(is_waf_block_response(404, {"server": "cloudflare"}, "Page not found"))

    def test_assess_scan_coverage_statuses_complete_degraded_blocked(self):
        ok = assess_scan_coverage({"requests": 50, "errors": 0, "throttled": 0, "waf_blocks": 0, "status_counts": {"200": 50}})
        self.assertEqual(ok["status"], "COMPLETE")
        self.assertEqual(ok["coverage_score"], 100)
        self.assertEqual(ok["warnings"], [])

        deg = assess_scan_coverage({"requests": 40, "errors": 0, "throttled": 10, "waf_blocks": 0, "status_counts": {"200": 30, "429": 10}})
        self.assertEqual(deg["status"], "DEGRADED")
        self.assertLess(deg["coverage_score"], 85)
        self.assertTrue(any("--delay" in w for w in deg["warnings"]))

        blk = assess_scan_coverage(
            {"requests": 20, "errors": 0, "throttled": 0, "waf_blocks": 16, "status_counts": {"403": 16, "200": 4}},
            waf_detected="Cloudflare",
        )
        self.assertEqual(blk["status"], "BLOCKED")
        self.assertLess(blk["coverage_score"], 45)
        self.assertTrue(any("Cloudflare" in w for w in blk["warnings"]))

        dead = assess_scan_coverage({"requests": 0, "errors": 6, "throttled": 0, "waf_blocks": 0, "status_counts": {}})
        self.assertEqual(dead["status"], "BLOCKED")
        self.assertEqual(dead["coverage_score"], 0)

    def test_persistent_session_and_async_http_record_waf_blocks(self):
        tel_sync = HttpTelemetry()
        with PersistentSession(timeout=5.0, telemetry=tel_sync) as sess:
            for _ in range(3):
                sess.request("GET", f"{self.url}/waf", follow_redirects=False)
        snap_sync = tel_sync.snapshot()
        self.assertEqual(snap_sync["waf_blocks"], 3)

        tel_async = HttpTelemetry()
        run_async_batch(
            [{"method": "GET", "url": f"{self.url}/waf"} for _ in range(3)],
            concurrency=3,
            timeout=5.0,
            telemetry=tel_async,
        )
        snap_async = tel_async.snapshot()
        self.assertEqual(snap_async["waf_blocks"], 3)

    def test_coverage_warning_rendered_and_escaped_in_reports_and_cli(self):
        rep = Reporter("https://waf.example.test", timestamp_filenames=False)
        cov = assess_scan_coverage(
            {"requests": 10, "errors": 0, "throttled": 0, "waf_blocks": 9, "status_counts": {"403": 9, "200": 1}},
            waf_detected="<script>alert(1)</script>",
        )
        rep.set_coverage(cov)
        with tempfile.TemporaryDirectory() as tmpd:
            j_path = rep.save_json(output_dir=tmpd)
            m_path = rep.save_markdown(output_dir=tmpd)
            h_path = rep.save_html(output_dir=tmpd)

            with open(j_path, encoding="utf-8") as fh:
                j_doc = json.load(fh)
            self.assertEqual(j_doc["summary"]["coverage"]["status"], "BLOCKED")

            with open(m_path, encoding="utf-8") as fh:
                md_text = fh.read()
            self.assertIn("Scan Coverage Warning (BLOCKED", md_text)

            with open(h_path, encoding="utf-8") as fh:
                html_text = fh.read()
            self.assertIn("coverage-banner cov-blocked", html_text)
            self.assertNotIn("<script>alert(1)</script>", html_text)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_text)

        ci_md = rep.render_ci_summary()
        self.assertIn("> [!CAUTION]", ci_md)
        self.assertIn("Scan Coverage BLOCKED", ci_md)

        buf = io.StringIO()
        configure_ui(no_color=True, quiet=False)
        with contextlib.redirect_stdout(buf):
            print_audit_summary(
                domain="waf.example.test",
                counts={"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                risk_score=0,
                duration_s=1.2,
                telemetry={"requests": 10, "avg_latency_ms": 15, "errors": 0, "throttled": 0},
                coverage=cov,
            )
        cli_out = buf.getvalue()
        self.assertIn("Coverage", cli_out)
        self.assertIn("BLOCKED", cli_out)


class TestConfidenceNormalizationAndRootCauseGrouping(unittest.TestCase):
    def test_normalize_confidence_strict_three_tiers_and_evidence_snippet(self):
        cases = [
            {"module": "Template Vulnerability Audit", "title": "Git Exposure", "detail": "ref: refs/heads/main", "confidence": "confirmed"},
            {"module": "Directory Fuzzer", "title": "Exposed Sensitive Path: /admin", "detail": "Restricted (HTTP 403)", "confidence": "confirmed"},
            {"module": "Web Crawler", "title": "POST Form Missing Anti-CSRF Token", "detail": "No token", "confidence": "likely"},
            {"module": "DAST Injection Audit", "title": "Reflected XSS", "detail": "Marker echoed", "confidence": "likely", "corroborated_by": ["Web Crawler"]},
            {"module": "API Security Audit", "title": "OpenAPI Missing Auth", "detail": "Write ops open", "confidence": "likely"},
        ]
        expected = ["confirmed", "firm", "tentative", "confirmed", "firm"]
        for item, want in zip(cases, expected):
            got = normalize_confidence(item)
            self.assertEqual(got, want)
            self.assertIn(item["confidence"], ("confirmed", "firm", "tentative"))
            self.assertTrue(item.get("evidence_snippet"))
            self.assertLessEqual(len(item["evidence_snippet"]), 180)

    def test_group_root_cause_findings_collapses_systemic_but_preserves_distinct_vulns(self):
        raw = [
            {"severity": "LOW", "module": "Subdomain Deep Scan", "title": "Missing 4 Recommended Security Headers", "location": "https://a.example.test/", "detail": "CSP, HSTS"},
            {"severity": "LOW", "module": "Subdomain Deep Scan", "title": "Missing 4 Recommended Security Headers", "location": "https://b.example.test/", "detail": "CSP, HSTS"},
            {"severity": "LOW", "module": "Subdomain Deep Scan", "title": "Missing 4 Recommended Security Headers", "location": "https://c.example.test/", "detail": "CSP, HSTS"},
            {"severity": "HIGH", "module": "DAST Injection Audit", "title": "Reflected XSS", "location": "https://a.example.test/search?q=1", "detail": "Reflected in HTML"},
            {"severity": "HIGH", "module": "DAST Injection Audit", "title": "Reflected XSS", "location": "https://a.example.test/profile?name=1", "detail": "Reflected in attr"},
            {"severity": "LOW", "module": "Misconfiguration Audit", "title": "Clickjacking", "location": "https://a.example.test/", "detail": "Missing XFO"},
        ]
        grouped = group_root_cause_findings(raw)
        # 3 identical header findings -> 1; 2 DAST findings -> stay 2; 1 single Clickjacking -> untouched
        self.assertEqual(len(grouped), 4)
        hdr = [f for f in grouped if "Security Headers" in f["title"]][0]
        self.assertEqual(hdr["affected_count"], 3)
        self.assertEqual(len(hdr["affected_locations"]), 3)
        dast = [f for f in grouped if f["module"] == "DAST Injection Audit"]
        self.assertEqual(len(dast), 2)
        cj = [f for f in grouped if f["title"] == "Clickjacking"][0]
        self.assertNotIn("affected_count", cj)

    def test_html_and_markdown_render_affected_locations_safely(self):
        rep = Reporter("https://example.test", timestamp_filenames=False)
        rep.add_result("Subdomain Deep Scan", {
            "findings": [
                {"name": "Missing 3 Recommended Security Headers", "severity": "LOW", "url": "https://a.example.test/", "evidence": "CSP, HSTS, XFO"},
                {"name": "Missing 3 Recommended Security Headers", "severity": "LOW", "url": "https://b.example.test/", "evidence": "CSP, HSTS, XFO"},
            ]
        })
        findings = rep.extract_security_findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["affected_count"], 2)
        with tempfile.TemporaryDirectory() as tmpd:
            h_path = rep.save_html(output_dir=tmpd)
            m_path = rep.save_markdown(output_dir=tmpd)
            with open(h_path, encoding="utf-8") as fh:
                h_txt = fh.read()
            with open(m_path, encoding="utf-8") as fh:
                m_txt = fh.read()
            self.assertIn("Affects 2 locations", h_txt)
            self.assertIn("(x2 locations)", m_txt)


class TestAccuracyBenchmarkHarness(unittest.TestCase):
    def test_run_accuracy_benchmark_meets_precision_recall_and_trap_gates(self):
        res = run_accuracy_benchmark(verbose=False)
        m = res["metrics"]
        self.assertEqual(m["precision_pct"], 100.0)
        self.assertEqual(m["recall_pct"], 100.0)
        self.assertEqual(m["false_positives_on_traps"], 0)
        self.assertEqual(m["trap_suppression_pct"], 100.0)
        self.assertTrue(res["waf_coverage_check"]["verified"])
        self.assertEqual(res["waf_coverage_check"]["status"], "BLOCKED")

        with tempfile.TemporaryDirectory() as tmpd:
            out_json = os.path.join(tmpd, "scorecard.json")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = benchmark_main(["--quiet", "--json", out_json, "--min-precision", "95", "--min-recall", "90"])
            self.assertEqual(rc, 0, msg=buf.getvalue())
            self.assertTrue(os.path.isfile(out_json))
            with open(out_json, encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved["metrics"]["precision_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
