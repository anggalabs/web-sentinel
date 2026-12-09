"""Stage 4 tests: CI Step Summary (--summary-md / --github-summary), action.yml v5.3, and SQLite History Diff API."""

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

from core.diff import diff_findings, summarize_diff_risk
from core.reporter import Reporter
from core.yaml_lite import load_yaml_text
from webui.server import create_server


class _Stage4MockHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/actuator/metrics":
            body = json.dumps({"names": ["jvm.memory.used"]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "9")
        self.end_headers()
        self.wfile.write(b"Not Found")


class Stage4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Stage4MockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=3)

    def test_ci_step_summary_markdown_standalone_and_with_diff(self):
        rep = Reporter(target="api.example.test", timestamp_filenames=False)
        rep.set_telemetry({"requests": 42, "avg_latency_ms": 18.5, "rps": 35.0, "errors": 0, "throttled": 0})
        rep.set_profile({"total_wall_s": 1.2})
        rep.add_result(
            "Template Vulnerability Audit",
            {
                "findings": [
                    {
                        "id": "spring_actuator_sensitive_matrix",
                        "name": "Spring Actuator Metrics",
                        "severity": "HIGH",
                        "category": "Misconfiguration",
                        "url": "https://api.example.test/actuator/metrics",
                        "path": "/actuator/metrics",
                        "description": "Exposed metrics",
                    }
                ]
            },
        )
        curr_findings = rep.extract_security_findings()
        md_plain = rep.render_ci_summary()
        self.assertIn("## Web-Sentinel Security Audit — `api.example.test`", md_plain)
        self.assertIn("### Top Findings", md_plain)
        self.assertIn("Spring Actuator Metrics", md_plain)
        self.assertIn("`42` requests in `1.2s`", md_plain)

        delta = diff_findings([], curr_findings)
        risk = summarize_diff_risk([], curr_findings)
        with tempfile.TemporaryDirectory() as tmpdir:
            sum_path = os.path.join(tmpdir, "summary.md")
            rep.save_ci_summary(sum_path, delta=delta, risk=risk, baseline_name="base.json", append=False)
            rep.save_ci_summary(sum_path, delta=delta, risk=risk, baseline_name="base.json", append=True)
            with open(sum_path, "r", encoding="utf-8") as fh:
                content = fh.read()
        self.assertEqual(content.count("### Baseline Diff vs `base.json`"), 2)
        self.assertIn("| `NEW` | **HIGH** |", content)
        self.assertIn("Risk Delta:", content)

    def test_cli_summary_md_and_github_step_summary_env(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sentinel_py = os.path.join(repo_root, "sentinel.py")

        with tempfile.TemporaryDirectory() as tmpdir:
            baseline = os.path.join(tmpdir, "baseline.json")
            with open(baseline, "w", encoding="utf-8") as fh:
                json.dump({"target": "127.0.0.1", "scan_time": "2026-12-08", "summary": {"aggregated_findings": []}}, fh)

            gh_summary = os.path.join(tmpdir, "gh_step_summary.md")
            env = dict(os.environ)
            env["GITHUB_STEP_SUMMARY"] = gh_summary

            proc = subprocess.run(
                [
                    sys.executable,
                    sentinel_py,
                    "-t",
                    self.base_url,
                    "-m",
                    "7",
                    "--template-pack",
                    "v4-dsl",
                    "--async-http",
                    "--diff",
                    baseline,
                    "--github-summary",
                    "--format",
                    "json",
                    "-o",
                    tmpdir,
                ],
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=45,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertTrue(os.path.isfile(gh_summary))
            with open(gh_summary, "r", encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("## Web-Sentinel Security Audit", text)
            self.assertIn("### Baseline Diff vs `baseline.json`", text)
            self.assertIn("`NEW`", text)

    def test_action_yml_schema_inputs_outputs_and_safe_env_wiring(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        action_path = os.path.join(repo_root, "action.yml")
        with open(action_path, "r", encoding="utf-8") as fh:
            raw = fh.read()
        data = load_yaml_text(raw)
        self.assertIsInstance(data, dict)

        inputs = data.get("inputs") or {}
        for key in ("target", "modules", "profile", "template-packs", "async-http", "profile-scan",
                    "diff-baseline", "fail-on-new", "step-summary", "upload-sarif"):
            self.assertIn(key, inputs, f"Missing action.yml input: {key}")

        outputs = data.get("outputs") or {}
        for key in ("reports-dir", "sarif-file", "diff-summary-file", "exit-code"):
            self.assertIn(key, outputs, f"Missing action.yml output: {key}")

        # Ensure shell run block reads inputs via $WS_* env vars rather than unescaped ${{ inputs.* }}
        run_step = data["runs"]["steps"][1]
        run_script = str(run_step.get("run") or "")
        self.assertNotIn("${{ inputs.", run_script)
        self.assertIn("--github-summary", run_script)
        self.assertIn("--fail-on-new", run_script)
        self.assertIn("diff_*.sarif", run_script)

    def test_webui_sqlite_history_diff_export_and_triage_filtering(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            srv = create_server(
                host="127.0.0.1",
                port=0,
                output_dir=tmpdir,
                db_path=os.path.join(tmpdir, "ws.db"),
                start_scheduler=False,
            )
            store = srv.store
            # Save two scans directly in SQLite (no report JSON files on disk!)
            f_unchanged = {
                "fingerprint": "fp_unchanged_001",
                "severity": "LOW",
                "module": "Security Headers & Tech",
                "title": "Missing HSTS",
                "location": "https://hist.test/",
                "detail": "HSTS missing",
            }
            f_fixed = {
                "fingerprint": "fp_fixed_002",
                "severity": "MEDIUM",
                "module": "Misconfiguration Audit",
                "title": "Permissive CORS",
                "location": "https://hist.test/api",
                "detail": "Origin reflected",
            }
            f_new_real = {
                "fingerprint": "fp_new_real_003",
                "severity": "HIGH",
                "module": "Template Vulnerability Audit",
                "title": "Actuator Metrics Exposed",
                "location": "https://hist.test/actuator/metrics",
                "detail": "Metrics JSON public",
            }
            f_new_fp = {
                "fingerprint": "fp_false_pos_004",
                "severity": "CRITICAL",
                "module": "Directory Fuzzer",
                "title": "Synthetic False Positive",
                "location": "https://hist.test/fake",
                "detail": "Ignored via triage",
            }
            store.save_scan(
                scan_id="scanold00001",
                target="https://hist.test",
                domain="hist.test",
                url="https://hist.test",
                status="done",
                modules=["3", "6"],
                options={"async_http": True},
                counts={"CRITICAL": 0, "HIGH": 0, "MEDIUM": 1, "LOW": 1, "INFO": 0},
                findings=[f_unchanged, f_fixed],
                created_at=1700000000.0,
            )
            store.save_scan(
                scan_id="scannew00002",
                target="https://hist.test",
                domain="hist.test",
                url="https://hist.test",
                status="done",
                modules=["3", "7"],
                options={"async_http": True},
                counts={"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1, "INFO": 0},
                findings=[f_unchanged, f_new_real, f_new_fp],
                created_at=1700003600.0,
            )
            # Mark f_new_fp as false_positive so SQLite diff must suppress it
            store.set_triage("fp_false_pos_004", status="false_positive", note="Verified benign", target="hist.test")

            ui_base = f"http://127.0.0.1:{srv.server_address[1]}"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Single scan record lookup
                with urlopen(f"{ui_base}/api/history/scannew00002", timeout=10) as r:
                    rec = json.loads(r.read().decode("utf-8"))
                self.assertEqual(rec["id"], "scannew00002")
                self.assertEqual(len(rec["findings"]), 3)

                # 2. SQLite history diff JSON (false_positive suppressed -> only 1 new, 1 fixed, 1 unchanged)
                qs = "current=scannew00002&previous=scanold00001"
                with urlopen(f"{ui_base}/api/history/diff?{qs}", timeout=10) as r:
                    ddata = json.loads(r.read().decode("utf-8"))
                self.assertEqual(ddata["diff"]["summary"], {"new": 1, "fixed": 1, "unchanged": 1, "regressed": 0})
                self.assertEqual(ddata["diff"]["new"][0]["title"], "Actuator Metrics Exposed")
                self.assertIn("risk_delta", ddata["risk"])

                # 3. Export HTML, PR Markdown, and Delta SARIF straight from SQLite history
                for fmt, needle in (
                    ("html", "Executive Diff"),
                    ("md", "## New Findings (1)"),
                    ("sarif", '"deltaStatus": "new"'),
                ):
                    with urlopen(f"{ui_base}/api/history/diff/export?{qs}&format={fmt}", timeout=10) as r:
                        self.assertEqual(r.status, 200)
                        self.assertIn("attachment;", r.headers.get("Content-Disposition", ""))
                        self.assertIn("sandbox;", r.headers.get("Content-Security-Policy", ""))
                        body = r.read().decode("utf-8")
                        self.assertIn(needle, body)

                # 4. Invalid format -> 400; nonexistent scan -> 404
                with self.assertRaises(HTTPError) as e400:
                    urlopen(f"{ui_base}/api/history/diff/export?{qs}&format=zip", timeout=10)
                try:
                    self.assertEqual(e400.exception.code, 400)
                finally:
                    e400.exception.close()

                with self.assertRaises(HTTPError) as e404:
                    urlopen(f"{ui_base}/api/history/diff?current=missing12345&previous=scanold00001", timeout=10)
                try:
                    self.assertEqual(e404.exception.code, 404)
                finally:
                    e404.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
