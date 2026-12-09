"""Stage 3 tests: Async Fuzzer & Crawler, Executive Diff Exporters (HTML/MD/Delta SARIF), and Curated Template Packs."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import urlopen

from core.diff import (
    diff_fail_on_triggered,
    diff_findings,
    render_diff_html,
    render_diff_markdown,
    render_diff_sarif,
    save_diff_reports,
    summarize_diff_risk,
)
from core.http_client import HttpTelemetry, PersistentSession
from core.reporter import Reporter
from modules.crawler import run_web_crawler
from modules.fuzzer import run_directory_fuzzer
from modules.templates_scanner import (
    TEMPLATE_PACKS,
    list_template_packs,
    load_templates,
    resolve_template_packs,
)
from webui.server import create_server, parse_scan_request


def _synthetic_gh_token() -> str:
    return "gh" + "p_" + ("A1b2C3d4E5f6" * 3)


class _Stage3MockHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/":
            body = (
                b"<html><head><title>Stage 3 Portal</title></head><body>"
                b"<a href='/dashboard?tab=overview'>Dashboard</a>"
                b"<form action='/profile' method='POST'><input name='bio'></form>"
                b"<script src='/static/app.js'></script>"
                b"</body></html>"
            )
            self._send(200, body, "text/html; charset=utf-8")
            return

        if self.path.startswith("/dashboard"):
            body = b"<html><body><h1>Dashboard</h1><a href='/reports/export?fmt=csv'>Export</a></body></html>"
            self._send(200, body, "text/html; charset=utf-8")
            return

        if self.path == "/static/app.js":
            body = b'const api = "/api/v3/billing"; // jquery v3.5.1'
            self._send(200, body, "application/javascript")
            return

        if self.path == "/static/app.js.map":
            tok = _synthetic_gh_token()
            src = f'export const ep = "/api/v3/internal/audit"; const k = "{tok}";'
            data = {"version": 3, "sources": ["src/billing.ts"], "mappings": "AAAA", "sourcesContent": [src]}
            self._send(200, json.dumps(data).encode("utf-8"), "application/json")
            return

        if self.path == "/.env":
            self._send(200, b"APP_ENV=staging\nDB_HOST=10.0.0.5\n", "text/plain")
            return

        if self.path == "/.git/HEAD":
            self._send(200, b"ref: refs/heads/main\n", "text/plain")
            return

        if self.path == "/admin":
            self._send(403, b"Forbidden", "text/plain")
            return

        if self.path == "/config.json":
            # SPA index.html fallback on a non-HTML path — fuzzer must suppress it
            self._send(200, b'<!DOCTYPE html><html><head><title>App</title></head><body><div id="root"></div></body></html>', "text/html")
            return

        if self.path == "/actuator/metrics":
            body = json.dumps({"names": ["jvm.memory.used"]}).encode("utf-8")
            self._send(200, body, "application/json")
            return

        if self.path == "/robots.txt" or self.path == "/sitemap.xml":
            self._send(404, b"Not Found", "text/plain")
            return

        # Soft-404 custom 200 page for nonexistent paths
        body = f"<html><body>Custom Soft 404 Page — Resource {self.path} could not be located on this host.</body></html>".encode("utf-8")
        self._send(200, body, "text/html; charset=utf-8")

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Stage3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Stage3MockHandler)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=3)

    # ------------------------------------------------------------------ Async Fuzzer & Crawler
    def test_fuzzer_async_mode_soft404_spa_and_verification(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt", encoding="utf-8") as wl:
            wl.write("/.env\n/.git/HEAD\n/admin\n/config.json\n/does-not-exist-xyz\n")
            wl_path = wl.name

        try:
            tel = HttpTelemetry()
            with PersistentSession(timeout=5.0, telemetry=tel) as sess:
                res = run_directory_fuzzer(
                    self.base_url,
                    custom_wordlist_path=wl_path,
                    threads=8,
                    session=sess,
                    use_async=True,
                )
            self.assertEqual(res["mode"], "async-h1")
            entries = {e["path"]: e for e in res["entries"]}
            self.assertIn("/.env", entries)
            self.assertIn("Verified KEY=VAL", entries["/.env"]["size"])
            self.assertIn("/.git/HEAD", entries)
            self.assertIn("Verified Git HEAD", entries["/.git/HEAD"]["size"])
            self.assertIn("/admin", entries)
            self.assertEqual(entries["/admin"]["status"], 403)
            # Both SPA fallback & Soft-404 must be filtered out
            self.assertNotIn("/config.json", entries)
            self.assertNotIn("/does-not-exist-xyz", entries)
            self.assertGreaterEqual(tel.snapshot()["requests"], 7)  # 2 calibration + 5 paths
        finally:
            os.unlink(wl_path)

    def test_crawler_async_mode_pages_js_and_sourcemap(self):
        tel = HttpTelemetry()
        with PersistentSession(timeout=5.0, telemetry=tel) as sess:
            res = run_web_crawler(
                self.base_url,
                max_pages=10,
                max_depth=2,
                max_scripts=10,
                session=sess,
                threads=8,
                mine_params=False,
                use_async=True,
            )
        self.assertEqual(res["mode"], "async-h1")
        self.assertGreaterEqual(res["pages_visited"], 2)
        self.assertIn("tab", res["parameters"])
        self.assertIn("bio", res["parameters"])
        self.assertTrue(any("/api/v3/billing" in ep for ep in res["endpoints"]))
        self.assertTrue(any("/api/v3/internal/audit" in ep for ep in res["endpoints"]))
        self.assertEqual(len(res["exposed_sourcemaps"]), 1)
        self.assertTrue(any("GitHub" in s["type"] for s in res["exposed_secrets"]))
        self.assertGreater(tel.snapshot()["requests"], 0)

    # ------------------------------------------------------------------ Executive Diff Exporters
    def test_diff_exporters_html_markdown_sarif_and_xss_escaping(self):
        prev = [
            {
                "severity": "MEDIUM",
                "module": "Template Vulnerability Audit",
                "title": "Exposed Metrics",
                "location": "https://app.test/actuator/metrics",
                "detail": "Metrics accessible",
                "cwe": "CWE-200",
                "owasp": "A05:2021",
            },
            {
                "severity": "HIGH",
                "module": "Misconfiguration Audit",
                "title": "Wildcard CORS",
                "location": "https://app.test/",
                "detail": "Reflected Origin",
                "cwe": "CWE-942",
            },
            {
                "severity": "LOW",
                "module": "Security Headers & Tech",
                "title": "Missing Referrer-Policy",
                "location": "https://app.test/",
                "detail": "Header missing",
            },
        ]
        curr = [
            {
                "severity": "HIGH",  # Regressed from MEDIUM
                "module": "Template Vulnerability Audit",
                "title": "Exposed Metrics",
                "location": "https://app.test/actuator/metrics",
                "detail": "Now exposes secrets",
                "cwe": "CWE-200",
                "owasp": "A05:2021",
            },
            {
                "severity": "CRITICAL",  # New finding with XSS-like payload in detail/location
                "module": "DAST Injection Audit",
                "title": "Reflected XSS",
                "location": "https://app.test/search?q=<script>alert(1)</script>",
                "detail": "Unescaped <script>alert(1)</script>",
                "cwe": "CWE-79",
                "owasp": "A03:2021",
                "poc_curl": "curl -i -sS -k 'https://app.test/search?q=test'",
            },
            {
                "severity": "LOW",  # Unchanged
                "module": "Security Headers & Tech",
                "title": "Missing Referrer-Policy",
                "location": "https://app.test/",
                "detail": "Header missing",
            },
        ]

        delta = diff_findings(prev, curr)
        risk = summarize_diff_risk(prev, curr)
        self.assertEqual(delta["summary"], {"new": 1, "fixed": 1, "unchanged": 1, "regressed": 1})
        self.assertGreater(risk["risk_delta"], 0)
        self.assertTrue(diff_fail_on_triggered(delta, "critical"))
        self.assertTrue(diff_fail_on_triggered(delta, "high"))

        # When only fixed/unchanged exist, fail-on-new must NOT trigger
        clean_delta = diff_findings(prev, [prev[2]])
        self.assertFalse(diff_fail_on_triggered(clean_delta, "low"))

        curr_meta = {"name": "curr.json", "target": "app.test", "scan_time": "2026-12-09 22:00:00"}
        prev_meta = {"name": "prev.json", "target": "app.test", "scan_time": "2026-12-08 22:00:00"}

        html_doc = render_diff_html(delta, curr_meta, prev_meta, risk=risk)
        self.assertIn("Executive Diff", html_doc)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)
        self.assertIn("PoC (curl)", html_doc)

        md_doc = render_diff_markdown(delta, curr_meta, prev_meta, risk=risk)
        self.assertIn("## New Findings (1)", md_doc)
        self.assertIn("## Regressed Findings (1)", md_doc)
        self.assertIn("## Fixed Findings (1)", md_doc)

        sarif = render_diff_sarif(delta, curr_meta)
        self.assertEqual(sarif["version"], "2.1.0")
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 2)  # ONLY new + regressed!
        statuses = {r["properties"]["deltaStatus"] for r in results}
        self.assertEqual(statuses, {"new", "regressed"})

        with tempfile.TemporaryDirectory() as tmpdir:
            saved = save_diff_reports(delta, curr_meta, prev_meta, output_dir=tmpdir, formats=("html", "md", "sarif", "json"), risk=risk)
            self.assertEqual(len(saved), 4)
            for p in saved:
                self.assertTrue(os.path.isfile(p))

    # ------------------------------------------------------------------ Curated Template Packs
    def test_curated_template_packs_filtering_and_validation(self):
        packs = list_template_packs()
        self.assertEqual(len(packs), len(TEMPLATE_PACKS))
        for p in packs:
            self.assertGreater(p["count"], 0, f"Pack '{p['id']}' matched 0 templates")

        v4_rules = load_templates(packs=["v4-dsl"])
        self.assertGreaterEqual(len(v4_rules), 3)
        v4_ids = {t["id"] for t in v4_rules}
        self.assertIn("spring_actuator_sensitive_matrix", v4_ids)
        self.assertIn("exposed_config_matrix_dsl", v4_ids)

        multi = load_templates(packs=["java-spring", "python-web"])
        multi_ids = {t["id"] for t in multi}
        self.assertIn("spring_actuator_env", multi_ids)
        self.assertIn("django_debug_mode_exposure", multi_ids)

        with self.assertRaises(ValueError):
            resolve_template_packs(["does-not-exist"])

    # ------------------------------------------------------------------ CLI Stage 3 End-to-End
    def test_cli_list_packs_and_offline_diff_reports_with_fail_on(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sentinel_py = os.path.join(repo_root, "sentinel.py")

        proc_packs = subprocess.run(
            [sys.executable, sentinel_py, "--list-packs"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        self.assertEqual(proc_packs.returncode, 0, proc_packs.stderr)
        self.assertIn("quick-wins", proc_packs.stdout)
        self.assertIn("v4-dsl", proc_packs.stdout)

        with tempfile.TemporaryDirectory() as tmpdir:
            old_rep = os.path.join(tmpdir, "old.json")
            new_rep = os.path.join(tmpdir, "new.json")
            out_dir = os.path.join(tmpdir, "out")

            base_f = {"severity": "LOW", "module": "Headers", "title": "Missing HSTS", "location": "https://a.test/"}
            new_f = {"severity": "HIGH", "module": "Templates", "title": "Actuator Metrics", "location": "https://a.test/actuator/metrics"}

            with open(old_rep, "w", encoding="utf-8") as fh:
                json.dump({"target": "a.test", "scan_time": "2026-12-08", "summary": {"aggregated_findings": [base_f]}}, fh)
            with open(new_rep, "w", encoding="utf-8") as fh:
                json.dump({"target": "a.test", "scan_time": "2026-12-09", "summary": {"aggregated_findings": [base_f, new_f]}}, fh)

            # Should exit 2 because new HIGH finding meets --fail-on high
            proc_fail = subprocess.run(
                [sys.executable, sentinel_py, "--diff-reports", old_rep, new_rep, "--fail-on", "high", "-o", out_dir],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(proc_fail.returncode, 2, proc_fail.stdout + proc_fail.stderr)
            files = os.listdir(out_dir)
            self.assertTrue(any(f.endswith(".html") for f in files))
            self.assertTrue(any(f.endswith(".md") for f in files))
            self.assertTrue(any(f.endswith(".sarif") for f in files))

            # Comparing identical reports should exit 0 even with --fail-on low
            proc_ok = subprocess.run(
                [sys.executable, sentinel_py, "--diff-reports", old_rep, old_rep, "--fail-on", "low", "-o", out_dir],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)

    def test_cli_live_scan_with_template_pack_and_diff_fail_on_new(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sentinel_py = os.path.join(repo_root, "sentinel.py")

        with tempfile.TemporaryDirectory() as tmpdir:
            baseline = os.path.join(tmpdir, "baseline.json")
            # Baseline already knows about actuator/metrics -> should NOT fail under --fail-on-new!
            known = {
                "severity": "HIGH",
                "module": "Template Vulnerability Audit",
                "title": "Spring Boot Actuator Diagnostic Endpoints Exposure",
                "location": f"{self.base_url}/actuator/metrics",
            }
            with open(baseline, "w", encoding="utf-8") as fh:
                json.dump({"target": "127.0.0.1", "scan_time": "2026-12-08", "summary": {"aggregated_findings": [known]}}, fh)

            out_dir = os.path.join(tmpdir, "out")
            proc = subprocess.run(
                [
                    sys.executable, sentinel_py,
                    "-t", self.base_url,
                    "-m", "7",
                    "--template-pack", "v4-dsl",
                    "--async-http",
                    "--diff", baseline,
                    "--fail-on", "high",
                    "--fail-on-new",
                    "--format", "json",
                    "-o", out_dir,
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=45,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("Diff vs baseline.json", proc.stdout)
            self.assertTrue(any(f.startswith("diff_") and f.endswith(".sarif") for f in os.listdir(out_dir)))

    # ------------------------------------------------------------------ Web Dashboard Stage 3 APIs
    def test_webui_diff_export_and_template_packs_api(self):
        _, _, opts = parse_scan_request({
            "target": "example.com",
            "modules": ["7"],
            "template_packs": "quick-wins,v4-dsl",
            "authorized": True,
        })
        self.assertEqual(opts["template_packs"], ["quick-wins", "v4-dsl"])

        with self.assertRaises(ValueError):
            parse_scan_request({
                "target": "example.com",
                "modules": ["7"],
                "template_packs": "bad-pack-name",
                "authorized": True,
            })

        with tempfile.TemporaryDirectory() as tmpdir:
            rep1 = Reporter(target="demo.test", timestamp_filenames=False)
            rep1.add_result("Security Headers & Tech", {
                "final_url": "https://demo.test/",
                "headers_audit": {"Strict-Transport-Security": "MISSING"},
            })
            r1 = rep1.save_json(output_dir=tmpdir, filename_prefix="report_demo_20261208_100000")

            rep2 = Reporter(target="demo.test", timestamp_filenames=False)
            rep2.add_result("Security Headers & Tech", {
                "final_url": "https://demo.test/",
                "headers_audit": {"Strict-Transport-Security": "MISSING"},
            })
            rep2.add_result("Template Vulnerability Audit", {
                "findings": [{
                    "id": "spring_actuator_sensitive_matrix",
                    "name": "Exposed Actuator",
                    "severity": "HIGH",
                    "category": "Misconfiguration",
                    "url": "https://demo.test/actuator/metrics",
                    "path": "/actuator/metrics",
                    "description": "Actuator metrics exposed",
                }]
            })
            r2 = rep2.save_json(output_dir=tmpdir, filename_prefix="report_demo_20261209_100000")

            srv = create_server(
                host="127.0.0.1",
                port=0,
                output_dir=tmpdir,
                db_path=os.path.join(tmpdir, "ws.db"),
                start_scheduler=False,
            )
            ui_base = f"http://127.0.0.1:{srv.server_address[1]}"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urlopen(f"{ui_base}/api/templates/packs", timeout=10) as r:
                    pdata = json.loads(r.read().decode("utf-8"))
                self.assertEqual(len(pdata["packs"]), len(TEMPLATE_PACKS))

                with urlopen(f"{ui_base}/api/templates", timeout=10) as r:
                    tdata = json.loads(r.read().decode("utf-8"))
                self.assertTrue(any("v4-dsl" in (x.get("packs") or []) for x in tdata["templates"]))

                b2 = os.path.basename(r2)
                b1 = os.path.basename(r1)
                with urlopen(f"{ui_base}/api/reports/{b2}/diff?other={b1}", timeout=10) as r:
                    ddata = json.loads(r.read().decode("utf-8"))
                self.assertEqual(ddata["diff"]["summary"]["new"], 1)
                self.assertGreater(ddata["risk"]["risk_delta"], 0)

                for fmt, needle in (("html", "Executive Diff"), ("md", "## New Findings"), ("sarif", '"deltaStatus": "new"')):
                    with urlopen(f"{ui_base}/api/reports/{b2}/diff/export?other={b1}&format={fmt}", timeout=10) as r:
                        self.assertEqual(r.status, 200)
                        self.assertIn("attachment;", r.headers.get("Content-Disposition", ""))
                        self.assertIn("sandbox;", r.headers.get("Content-Security-Policy", ""))
                        text = r.read().decode("utf-8")
                        self.assertIn(needle, text)

                with self.assertRaises(HTTPError) as ctx_err:
                    urlopen(f"{ui_base}/api/reports/{b2}/diff/export?other={b1}&format=exe", timeout=10)
                try:
                    self.assertEqual(ctx_err.exception.code, 400)
                finally:
                    ctx_err.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
