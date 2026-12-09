"""Stages 7 & 8 tests: Program Scope Engine (--scope-file), Curated Wordlist Profiles, Fingerprint-Deduped Issue Tracker Exporter, and Client Report Branding."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import Request, urlopen

from core.config import WORDLIST_PROFILES, get_wordlist_profile, list_wordlist_profiles
from core.diff import diff_findings, render_diff_html, render_diff_markdown
from core.http_client import PersistentSession
from core.issues import IssueExporter
from core.reporter import Reporter, render_workspace_report_html, render_workspace_report_markdown
from core.scope import load_scope_file, parse_scope_text
from modules.fuzzer import run_directory_fuzzer
from sentinel import ScanContext, ingest_subdomains, ingest_urls
from webui.server import create_server, parse_scan_request


class _Stage78MockHandler(BaseHTTPRequestHandler):
    created_github = []
    created_gitlab = []
    created_jira = []

    def log_message(self, format, *args):
        return

    def do_GET(self):
        # Mock Fuzzer endpoints
        if self.path == "/openapi.json":
            self._send(200, b'{"openapi":"3.1.0","paths":{}}', "application/json")
            return
        if self.path == "/healthz":
            self._send(200, b'{"status":"ok"}', "application/json")
            return

        # Mock GitHub open issues list
        if self.path.startswith("/repos/acme/app/issues"):
            self._send(200, json.dumps(self.created_github).encode("utf-8"), "application/json")
            return

        # Mock GitLab open issues list
        if self.path.startswith("/api/v4/projects/") and "/issues" in self.path:
            self._send(200, json.dumps(self.created_gitlab).encode("utf-8"), "application/json")
            return

        # Mock Jira search
        if self.path.startswith("/rest/api/2/search"):
            self._send(200, json.dumps({"issues": self.created_jira}).encode("utf-8"), "application/json")
            return

        self._send(404, b"Not Found", "text/plain")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

        if self.path == "/repos/acme/app/issues":
            num = len(self.created_github) + 1
            rec = {"number": num, "html_url": f"https://github.invalid/acme/app/issues/{num}", "title": body.get("title"), "body": body.get("body")}
            self.created_github.append(rec)
            self._send(201, json.dumps(rec).encode("utf-8"), "application/json")
            return

        if self.path.startswith("/api/v4/projects/") and self.path.endswith("/issues"):
            iid = len(self.created_gitlab) + 1
            rec = {"iid": iid, "web_url": f"https://gitlab.invalid/acme/app/-/issues/{iid}", "title": body.get("title"), "description": body.get("description")}
            self.created_gitlab.append(rec)
            self._send(201, json.dumps(rec).encode("utf-8"), "application/json")
            return

        if self.path == "/rest/api/2/issue":
            key = f"SEC-{len(self.created_jira) + 1}"
            fields = body.get("fields") or {}
            rec = {"key": key, "self": f"https://jira.invalid/browse/{key}", "fields": fields}
            self.created_jira.append(rec)
            self._send(201, json.dumps({"key": key, "self": rec["self"]}).encode("utf-8"), "application/json")
            return

        self._send(404, b"Not Found", "text/plain")

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Stage78Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Stage78MockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.httpd.server_address[1]}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=3)

    def setUp(self):
        _Stage78MockHandler.created_github.clear()
        _Stage78MockHandler.created_gitlab.clear()
        _Stage78MockHandler.created_jira.clear()

    # ------------------------------------------------------------------ Stage 7: Scope Engine
    def test_scope_policy_hackerone_text_and_json_rules(self):
        text_scope = """
# Bug Bounty Scope
*.example.com
!staging.example.com
!*.internal.example.com
!/admin/delete*
"""
        policy = parse_scope_text(text_scope)
        self.assertTrue(policy.active)
        self.assertTrue(policy.allows_host("api.example.com"))
        self.assertTrue(policy.allows_host("example.com"))
        self.assertFalse(policy.allows_host("staging.example.com"))
        self.assertFalse(policy.allows_host("db.internal.example.com"))
        self.assertFalse(policy.allows_host("other.org"))

        self.assertTrue(policy.allows_url("https://api.example.com/v1/users"))
        self.assertFalse(policy.allows_url("https://staging.example.com/v1/users"))
        self.assertFalse(policy.allows_url("https://api.example.com/admin/delete-all"))

        # JSON scope file + ScanContext ingest enforcement
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".json", encoding="utf-8") as fh:
            json.dump(
                {"in_scope": ["*.example.com"], "out_of_scope": ["staging.example.com", "/logout"]},
                fh,
            )
            scope_path = fh.name
        try:
            loaded = load_scope_file(scope_path)
            ctx = ScanContext(
                domain="example.com",
                url="https://example.com",
                reporter=Reporter(target="example.com", timestamp_filenames=False),
                scope_policy=loaded,
            )
            added_subs = ingest_subdomains(ctx, ["api.example.com", "staging.example.com", "evil.org"])
            self.assertEqual(added_subs, 1)
            self.assertEqual(ctx.discovered_subdomains, ["api.example.com"])

            added_urls = ingest_urls(
                ctx,
                [
                    "https://api.example.com/search?q=1",
                    "https://staging.example.com/search?q=1",
                    "https://api.example.com/logout?next=/",
                ],
            )
            self.assertEqual(added_urls, 1)
            self.assertEqual(ctx.historical_urls, ["https://api.example.com/search?q=1"])
        finally:
            os.unlink(scope_path)

    # ------------------------------------------------------------------ Stage 7: Curated Wordlist Profiles
    def test_curated_wordlist_profiles_tech_boost_and_async_fuzzer(self):
        profiles = list_wordlist_profiles()
        self.assertEqual(len(profiles), len(WORDLIST_PROFILES))
        for p in profiles:
            self.assertGreater(p["count"], 10)

        quick_wp = get_wordlist_profile("quick", detected_tech=["WordPress", "PHP"])
        self.assertIn("/wp-json/wp/v2/users", quick_wp)
        self.assertIn("/composer.json", quick_wp)

        with self.assertRaises(ValueError):
            get_wordlist_profile("nonexistent-profile")

        with PersistentSession(timeout=5.0) as sess:
            res = run_directory_fuzzer(
                self.base_url,
                wordlist_profile="api",
                threads=8,
                session=sess,
                use_async=True,
            )
        self.assertEqual(res["mode"], "async-h1")
        self.assertEqual(res["wordlist_profile"], "api")
        paths = {e["path"] for e in res["entries"]}
        self.assertIn("/openapi.json", paths)
        self.assertIn("/healthz", paths)

    # ------------------------------------------------------------------ Stage 8: Issue Tracker Exporter
    def test_issue_exporter_github_gitlab_jira_dedup_and_dry_run(self):
        demo_tok = "demo_" + "tracker_" + "tok_9911"
        findings = [
            {
                "fingerprint": "aaaa1111bbbb2222",
                "severity": "CRITICAL",
                "module": "Template Vulnerability Audit",
                "title": "Exposed .env Secrets",
                "location": "https://app.test/.env",
                "detail": "Public .env file",
                "cwe": "CWE-200",
                "owasp": "A05:2021",
                "poc_curl": "curl -i -sS -k 'https://app.test/.env'",
                "remediation": "Block /.env at reverse proxy.",
            },
            {
                "fingerprint": "cccc3333dddd4444",
                "severity": "HIGH",
                "module": "API Security Audit",
                "title": "Actuator Metrics Public",
                "location": "https://app.test/actuator/metrics",
                "detail": "Exposed actuator",
            },
            {
                "fingerprint": "eeee5555ffff6666",
                "severity": "LOW",
                "module": "Headers",
                "title": "Missing Referrer-Policy",
                "location": "https://app.test/",
                "detail": "Below min_severity",
            },
            {
                "fingerprint": "1111222233334444",
                "severity": "CRITICAL",
                "module": "DAST",
                "title": "Suppressed Finding",
                "location": "https://app.test/fake",
                "suppressed": True,
            },
        ]

        # 1. Dry-run creates zero remote issues
        gh_dry = IssueExporter("github", token=demo_tok, repo="acme/app", api_base=self.base_url)
        dry_res = gh_dry.export("app.test", findings, min_severity="high", dry_run=True, org_name="Acme Corp")
        self.assertTrue(dry_res["dry_run"])
        self.assertEqual(dry_res["eligible"], 2)
        self.assertEqual(dry_res["created_count"], 0)
        self.assertEqual(len(dry_res["preview"]), 2)
        self.assertEqual(len(_Stage78MockHandler.created_github), 0)

        # 2. GitHub live export + second run deduplicates 100%
        res1 = gh_dry.export("app.test", findings, min_severity="high", dry_run=False, org_name="Acme Corp")
        self.assertEqual(res1["created_count"], 2)
        self.assertEqual(res1["skipped_duplicates"], 0)
        self.assertIn("<!-- ws-fp:aaaa1111bbbb2222 -->", _Stage78MockHandler.created_github[0]["body"])
        self.assertIn("Acme Corp", _Stage78MockHandler.created_github[0]["body"])

        res2 = gh_dry.export("app.test", findings, min_severity="high", dry_run=False)
        self.assertEqual(res2["created_count"], 0)
        self.assertEqual(res2["skipped_duplicates"], 2)

        # 3. GitLab live export + dedup
        gl = IssueExporter("gitlab", token=demo_tok, project="acme/app", api_base=self.base_url)
        gl1 = gl.export("app.test", findings, min_severity="high", dry_run=False)
        self.assertEqual(gl1["created_count"], 2)
        gl2 = gl.export("app.test", findings, min_severity="high", dry_run=False)
        self.assertEqual(gl2["created_count"], 0)
        self.assertEqual(gl2["skipped_duplicates"], 2)

        # 4. Jira live export + label/description dedup
        jira = IssueExporter("jira", token=demo_tok, jira_email="sec@acme.test", project="SEC", api_base=self.base_url)
        j1 = jira.export("app.test", findings, min_severity="high", dry_run=False)
        self.assertEqual(j1["created_count"], 2)
        j2 = jira.export("app.test", findings, min_severity="high", dry_run=False)
        self.assertEqual(j2["created_count"], 0)
        self.assertEqual(j2["skipped_duplicates"], 2)

    # ------------------------------------------------------------------ Stage 8: Client Report Branding
    def test_report_branding_html_md_diff_workspace_and_xss_escaping(self):
        org = 'Acme <script>alert("x")</script> Security'
        title = "Q4 External Assessment — Portal"
        with tempfile.TemporaryDirectory() as tmpdir:
            rep = Reporter(target="portal.acme.test", timestamp_filenames=False, org_name=org, report_title=title)
            rep.add_result("Security Headers & Tech", {"final_url": "https://portal.acme.test/", "headers_audit": {"Strict-Transport-Security": "MISSING"}})
            html_p = rep.save_html(output_dir=tmpdir)
            md_p = rep.save_markdown(output_dir=tmpdir)

            with open(html_p, "r", encoding="utf-8") as fh:
                html_doc = fh.read()
            self.assertIn(title, html_doc)
            self.assertNotIn('<script>alert("x")</script>', html_doc)
            self.assertIn("&lt;script&gt;", html_doc)

            with open(md_p, "r", encoding="utf-8") as fh:
                md_doc = fh.read()
            self.assertIn(f"# {title}", md_doc)
            self.assertIn("Organization / Client:", md_doc)

        delta = diff_findings([], [])
        diff_html = render_diff_html(delta, {"target": "a.test"}, {"target": "a.test"}, org_name=org, report_title=title)
        self.assertIn(title, diff_html)
        self.assertNotIn('<script>alert("x")</script>', diff_html)
        diff_md = render_diff_markdown(delta, {"target": "a.test"}, {"target": "a.test"}, org_name=org, report_title=title)
        self.assertIn(f"# {title}", diff_md)

        ws = {"name": "acme-q4", "target_count": 0, "scan_count": 0, "risk_score": 0, "counts": {}, "total_findings": 0, "targets": [], "findings": []}
        ws_html = render_workspace_report_html(ws, org_name=org, report_title=title)
        self.assertIn(title, ws_html)
        self.assertNotIn('<script>alert("x")</script>', ws_html)
        ws_md = render_workspace_report_markdown(ws, org_name=org, report_title=title)
        self.assertIn(f"# {title}", ws_md)

    # ------------------------------------------------------------------ CLI & Web Dashboard
    def test_cli_stage7_8_flags_and_webui_endpoints(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sentinel_py = os.path.join(repo_root, "sentinel.py")

        # 1. CLI --list-wordlists
        proc_wl = subprocess.run(
            [sys.executable, sentinel_py, "--list-wordlists"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
        )
        self.assertEqual(proc_wl.returncode, 0, proc_wl.stderr)
        self.assertIn("quick", proc_wl.stdout)
        self.assertIn("cloud", proc_wl.stdout)

        # 2. CLI --issues-from-report with --issues-dry-run
        with tempfile.TemporaryDirectory() as tmpdir:
            rep = Reporter(target="app.test", timestamp_filenames=False, org_name="Acme Corp", report_title="Client Pentest")
            rep.add_result("Template Vulnerability Audit", {
                "findings": [{
                    "id": "env_file_leak", "name": "Exposed .env", "severity": "CRITICAL",
                    "url": "https://app.test/.env", "path": "/.env", "description": "Leaked env",
                }]
            })
            rep_json = rep.save_json(output_dir=tmpdir, filename_prefix="report_app_test")

            proc_iss = subprocess.run(
                [
                    sys.executable, sentinel_py,
                    "--issues-from-report", rep_json,
                    "--export-issues", "github",
                    "--issues-dry-run",
                    "--org-name", "Acme Corp",
                ],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=25,
            )
            self.assertEqual(proc_iss.returncode, 0, proc_iss.stdout + proc_iss.stderr)
            self.assertIn("dry-run", proc_iss.stdout)
            self.assertIn("eligible=1", proc_iss.stdout)

            # 3. Web Dashboard APIs & parse_scan_request validation
            _, _, opts = parse_scan_request({
                "target": "app.example.com",
                "modules": ["5"],
                "wordlist_profile": "api",
                "scope_rules": "*.example.com\n!staging.example.com",
                "org_name": "Acme Corp",
                "report_title": "Q4 Audit",
                "authorized": True,
            })
            self.assertEqual(opts["wordlist_profile"], "api")
            self.assertEqual(opts["org_name"], "Acme Corp")

            with self.assertRaises(ValueError):
                parse_scan_request({
                    "target": "app.example.com",
                    "modules": ["5"],
                    "wordlist_profile": "invalid-prof",
                    "authorized": True,
                })

            srv = create_server(
                host="127.0.0.1", port=0, output_dir=tmpdir, db_path=os.path.join(tmpdir, "ws.db"), start_scheduler=False
            )
            ui_base = f"http://127.0.0.1:{srv.server_address[1]}"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urlopen(f"{ui_base}/api/wordlists/profiles", timeout=10) as r:
                    wdata = json.loads(r.read().decode("utf-8"))
                self.assertEqual(len(wdata["profiles"]), len(WORDLIST_PROFILES))

                req = Request(
                    f"{ui_base}/api/issues/export",
                    data=json.dumps({
                        "provider": "github",
                        "report": os.path.basename(rep_json),
                        "min_severity": "high",
                        "dry_run": True,
                        "org_name": "Acme Corp",
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Origin": ui_base},
                    method="POST",
                )
                with urlopen(req, timeout=10) as r:
                    idata = json.loads(r.read().decode("utf-8"))
                self.assertTrue(idata["dry_run"])
                self.assertEqual(idata["eligible"], 1)
                self.assertEqual(len(idata["preview"]), 1)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
