"""Tests for Stage 1: CLI baseline/suppression helpers and Web Dashboard v5.2 synchronization."""

import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sentinel  # noqa: E402
from core.config_profile import (  # noqa: E402
    apply_suppressions,
    build_ignore_entry,
    export_ignore_from_report,
    export_ignore_from_triage,
    finding_fingerprint,
    load_ignore_rules,
    matches_ignore_rule,
    save_ignore_rules,
)
from core.reporter import Reporter  # noqa: E402
from core.storage import SentinelStore  # noqa: E402
from webui.server import ScanJob, create_server, parse_scan_request  # noqa: E402
from test_web_sentinel import MockVulnerableHandler  # noqa: E402


class BaselineSuppressionTests(unittest.TestCase):
    """Pure offline tests for .websentinel-ignore.json helpers, CLI commands, and external ingestion."""

    def test_build_save_and_match_ignore_rules_with_brackets_in_url(self):
        finding = {
            "module": "DAST Injection Audit",
            "title": "Reflected XSS",
            "location": "https://app.example.com/search?filter[0]=test&q=1",
            "severity": "HIGH",
        }
        fp = finding_fingerprint(finding)
        entry = build_ignore_entry(
            fp,
            reason="accepted-test-endpoint",
            module=finding["module"],
            title=finding["title"],
            location=finding["location"],
            severity=finding["severity"],
            target="app.example.com",
        )
        # Human context must live in comment/target, NOT fnmatch matcher keys like location
        self.assertEqual(entry["fingerprint"], fp)
        self.assertNotIn("location", entry)
        self.assertIn("comment", entry)
        self.assertTrue(matches_ignore_rule(finding, entry))

        with tempfile.TemporaryDirectory() as tmp:
            ign_path = os.path.join(tmp, "nested", ".websentinel-ignore.json")
            res1 = save_ignore_rules(ign_path, [entry])
            self.assertEqual(res1["added"], 1)
            self.assertEqual(res1["total"], 1)

            # Re-saving the same fingerprint deduplicates cleanly
            res2 = save_ignore_rules(ign_path, [entry, build_ignore_entry("deadbeef00112233", reason="fp")])
            self.assertEqual(res2["added"], 1)
            self.assertEqual(res2["total"], 2)

            loaded = load_ignore_rules(ign_path)
            active, suppressed = apply_suppressions([dict(finding)], rules=loaded)
            self.assertEqual(len(active), 0)
            self.assertEqual(len(suppressed), 1)
            self.assertEqual(suppressed[0]["suppressed_reason"], "accepted-test-endpoint")

    def test_export_ignore_from_triage_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SentinelStore(os.path.join(tmp, "sentinel.db"))
            store.set_triage("aaaa1111bbbb2222", "false_positive", note="CDN header", target="app.example.com")
            store.set_triage("cccc3333dddd4444", "accepted_risk", note="Legacy route", target="app.example.com")
            store.set_triage("eeee5555ffff6666", "open", note="Needs fix", target="app.example.com")
            store.set_triage("1111222233334444", "fixed", note="Patched", target="app.example.com")

            triage_rules = export_ignore_from_triage(store.get_triage_map())
            self.assertEqual([r["fingerprint"] for r in triage_rules], ["aaaa1111bbbb2222", "cccc3333dddd4444"])
            self.assertIn("CDN header", triage_rules[0]["reason"])
            self.assertIn("triage:accepted_risk", triage_rules[1]["reason"])

            # Build a real Reporter JSON report and export filtered severities
            rep = Reporter(target="example.com", profile="appsec")
            rep.add_result(
                "Security Headers & Tech",
                {
                    "headers_audit": {"X-Frame-Options": "MISSING"},
                    "missing_headers_count": 1,
                    "header_warnings": [],
                },
            )
            rep.add_result(
                "DAST Injection Audit",
                {
                    "findings": [
                        {
                            "name": "Error-Based SQLi",
                            "severity": "CRITICAL",
                            "url": "https://example.com/item?id=1",
                            "param": "id",
                            "evidence": "SQL syntax error",
                        }
                    ]
                },
            )
            json_path = rep.save_json(output_dir=tmp)

            all_rules = export_ignore_from_report(json_path)
            self.assertGreaterEqual(len(all_rules), 2)
            low_only = export_ignore_from_report(json_path, severities=["LOW"], reason="ci-low-baseline")
            self.assertEqual(len(low_only), 1)
            self.assertEqual(low_only[0]["reason"], "ci-low-baseline")
            self.assertIn("LOW", low_only[0]["comment"])

    def test_cli_ignore_add_and_export_ignore_commands(self):
        with tempfile.TemporaryDirectory() as tmp:
            ignore_file = os.path.join(tmp, ".websentinel-ignore.json")
            # 1) --ignore-add should succeed even when --ignore file does not exist yet
            proc_add = subprocess.run(
                [
                    sys.executable,
                    os.path.join(ROOT_DIR, "sentinel.py"),
                    "--ignore",
                    ignore_file,
                    "--ignore-add",
                    "abcdef0123456789",
                    "--ignore-reason",
                    "verified-fp",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_add.returncode, 0, msg=proc_add.stderr + proc_add.stdout)
            rules = load_ignore_rules(ignore_file)
            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0]["fingerprint"], "abcdef0123456789")
            self.assertEqual(rules[0]["reason"], "verified-fp")

            # 2) --export-ignore from SQLite triage DB
            db_path = os.path.join(tmp, "triage.db")
            store = SentinelStore(db_path)
            store.set_triage("9988776655443322", "accepted_risk", note="Waived by AppSec")
            exported_triage = os.path.join(tmp, "from-triage.json")
            proc_tri = subprocess.run(
                [
                    sys.executable,
                    os.path.join(ROOT_DIR, "sentinel.py"),
                    "--db",
                    db_path,
                    "--export-ignore",
                    exported_triage,
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_tri.returncode, 0, msg=proc_tri.stderr + proc_tri.stdout)
            tri_rules = load_ignore_rules(exported_triage)
            self.assertEqual([r["fingerprint"] for r in tri_rules], ["9988776655443322"])

            # 3) --export-ignore --from-report with --severity filter
            sample_report = os.path.join(tmp, "sample_report.json")
            with open(sample_report, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "target": "demo.example",
                        "summary": {
                            "aggregated_findings": [
                                {"module": "Headers", "title": "Low issue", "location": "https://demo.example", "severity": "LOW"},
                                {"module": "DAST", "title": "High issue", "location": "https://demo.example/q", "severity": "HIGH"},
                            ]
                        },
                    },
                    fh,
                )
            exported_rep = os.path.join(tmp, "from-report.json")
            proc_rep = subprocess.run(
                [
                    sys.executable,
                    os.path.join(ROOT_DIR, "sentinel.py"),
                    "--export-ignore",
                    exported_rep,
                    "--from-report",
                    sample_report,
                    "--severity",
                    "low",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(proc_rep.returncode, 0, msg=proc_rep.stderr + proc_rep.stdout)
            rep_rules = load_ignore_rules(exported_rep)
            self.assertEqual(len(rep_rules), 1)
            self.assertIn("Low issue", rep_rules[0]["comment"])

    def test_ingest_subdomains_and_urls_helpers(self):
        ctx = sentinel.ScanContext(
            domain="example.com",
            url="https://example.com",
            reporter=Reporter(target="example.com"),
            exclude=["/logout*"],
        )
        added_subs = sentinel.ingest_subdomains(
            ctx,
            "api.example.com\nhttps://staging.example.com/login\nother.org\n# comment\n",
        )
        self.assertEqual(added_subs, 2)
        self.assertEqual(ctx.discovered_subdomains, ["api.example.com", "staging.example.com"])

        added_urls = sentinel.ingest_urls(
            ctx,
            [
                "https://api.example.com/v1/items?id=5",
                "https://example.com/logout?next=/",
                "https://evil.org/phish?x=1",
            ],
        )
        self.assertEqual(added_urls, 1)
        self.assertIn("https://api.example.com/v1/items?id=5", ctx.discovered_endpoints)
        self.assertIn("id", ctx.discovered_params)

        with self.assertRaises(FileNotFoundError):
            sentinel.ingest_subdomains(ctx, "nonexistent_subdomains_xyz.txt", must_be_file=True)


class WebDashboardStage1Tests(unittest.TestCase):
    """Integration tests for Web Dashboard v5.2 backend sync, export endpoint, and SPA safety."""

    @classmethod
    def setUpClass(cls):
        cls.target = ThreadingHTTPServer(("127.0.0.1", 0), MockVulnerableHandler)
        threading.Thread(target=cls.target.serve_forever, daemon=True).start()
        cls.target_url = f"http://127.0.0.1:{cls.target.server_address[1]}"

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

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        hdrs = {"Host": f"127.0.0.1:{self.port}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
            hdrs["Origin"] = f"http://127.0.0.1:{self.port}"
        hdrs.update(headers or {})
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp, raw

    def get_json(self, path):
        resp, raw = self.request("GET", path)
        return resp.status, json.loads(raw)

    def wait_for(self, job_id, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            _, job = self.get_json(f"/api/jobs/{job_id}")
            if job["status"] in ("done", "cancelled", "error"):
                return job
            time.sleep(0.2)
        self.fail(f"job {job_id} did not finish")

    def test_meta_contains_v52_profiles_bounty_preset_and_updated_modules(self):
        status, meta = self.get_json("/api/meta")
        self.assertEqual(status, 200)
        self.assertEqual(meta["profiles"], ["appsec", "bugbounty", "critical"])
        self.assertEqual(meta["defaults"]["profile"], "appsec")
        self.assertEqual(meta["defaults"]["max_pages"], 30)
        self.assertEqual(meta["defaults"]["max_scripts"], 40)

        bounty = next((p for p in meta["presets"] if p["id"] == "bounty"), None)
        self.assertIsNotNone(bounty)
        self.assertEqual(bounty["profile"], "bugbounty")
        self.assertIn("11", bounty["modules"])
        self.assertIn("12", bounty["modules"])

        mod7 = next(m for m in meta["modules"] if m["id"] == "7")
        self.assertIn("v4", mod7["name"])
        self.assertIn("63", mod7["name"])

    def test_parse_scan_request_v52_options_and_secret_redaction(self):
        secret_val = "demo-" + "secret-" + "9911"
        inline_auth = json.dumps({"type": "headers", "headers": {"X-Demo-Key": secret_val}})
        inline_sec = json.dumps({"type": "headers", "headers": {"X-Demo-Key": "low-priv-val"}})

        _, modules, opts = parse_scan_request(
            {
                "target": "example.com",
                "modules": ["12", "4"],
                "profile": "bugbounty",
                "auth_profile": inline_auth,
                "auth_profile_secondary": inline_sec,
                "authz_write_probes": True,
                "oast_url": "https://oast.example.invalid/{{token}}",
                "oast_listen": "127.0.0.1:0",
                "import_subdomains": "api.example.com\nadmin.example.com",
                "import_urls": ["https://api.example.com/v1?id=1"],
                "authorized": True,
            }
        )
        self.assertEqual(modules, ["4", "12"])
        self.assertEqual(opts["profile"], "bugbounty")
        self.assertEqual(opts["max_pages"], 60)
        self.assertEqual(opts["max_sub_scan"], 15)
        self.assertTrue(opts["authz_write_probes"])
        self.assertEqual(opts["auth_profile"]["type"], "headers")

        # Verify ScanJob.summary() never leaks raw credentials/profiles
        job = ScanJob("example.com", modules, opts)
        summary_json = json.dumps(job.summary())
        self.assertNotIn(secret_val, summary_json)
        self.assertNotIn("low-priv-val", summary_json)
        self.assertTrue(job.summary()["options"]["has_auth_profile"])
        self.assertTrue(job.summary()["options"]["has_secondary_auth"])
        self.assertTrue(job.summary()["options"]["oast_enabled"])
        self.assertTrue(job.summary()["options"]["has_imported_subdomains"])
        self.assertTrue(job.summary()["options"]["has_imported_urls"])

        # Invalid option rejections
        with self.assertRaises(ValueError):
            parse_scan_request({"target": "example.com", "modules": ["3"], "profile": "invalid", "authorized": True})
        with self.assertRaises(ValueError):
            parse_scan_request({"target": "example.com", "modules": ["3"], "oast_listen": "badhost", "authorized": True})
        with self.assertRaises(ValueError):
            parse_scan_request({"target": "example.com", "modules": ["3"], "auth_profile": "{bad json", "authorized": True})

    def test_triage_export_ignore_endpoint(self):
        resp, _ = self.request(
            "POST",
            "/api/triage",
            body={"fingerprint": "1122334455667788", "status": "false_positive", "note": "Benign test"},
        )
        self.assertEqual(resp.status, 200)
        resp, _ = self.request(
            "POST",
            "/api/triage",
            body={"fingerprint": "8877665544332211", "status": "accepted_risk", "note": "Known exception"},
        )
        self.assertEqual(resp.status, 200)
        resp, _ = self.request(
            "POST",
            "/api/triage",
            body={"fingerprint": "0011223344556677", "status": "open", "note": "Still open"},
        )
        self.assertEqual(resp.status, 200)

        status, data = self.get_json("/api/triage/export-ignore")
        self.assertEqual(status, 200)
        fps = [r["fingerprint"] for r in data["ignore"]]
        self.assertIn("1122334455667788", fps)
        self.assertIn("8877665544332211", fps)
        self.assertNotIn("0011223344556677", fps)

        resp_dl, raw_dl = self.request("GET", "/api/triage/export-ignore?dl=1")
        self.assertEqual(resp_dl.status, 200)
        self.assertIn(".websentinel-ignore.json", resp_dl.getheader("Content-Disposition") or "")
        self.assertEqual(json.loads(raw_dl)["ignore"], data["ignore"])

    def test_live_bugbounty_scan_with_import_urls_and_oast_listener(self):
        payload = {
            "target": self.target_url,
            "profile": "bugbounty",
            "modules": ["3", "9"],
            "threads": 4,
            "timeout": 3,
            "format": "json",
            "no_blind": True,
            "oast_listen": "127.0.0.1:0",
            "import_urls": f"{self.target_url}/search?q=seed\nhttps://outofscope.example/x?a=1",
            "authorized": True,
        }
        resp, raw = self.request("POST", "/api/jobs", body=payload)
        self.assertEqual(resp.status, 201, msg=raw.decode("utf-8", errors="replace"))
        created = json.loads(raw)
        self.assertEqual(created["options"]["profile"], "bugbounty")
        self.assertTrue(created["options"]["oast_enabled"])
        self.assertTrue(created["options"]["has_imported_urls"])

        finished = self.wait_for(created["id"])
        self.assertEqual(finished["status"], "done", msg=finished.get("error"))
        findings = finished["results"]["findings"]
        # Bug Bounty profile suppresses missing security header N/A noise
        for f in findings:
            self.assertNotIn("Missing Security Header", f.get("title", ""))

    def test_app_js_static_safety_and_v52_renderers(self):
        app_js_path = os.path.join(ROOT_DIR, "webui", "static", "app.js")
        with open(app_js_path, "r", encoding="utf-8") as fh:
            src = fh.read()
        # Only the constant SVG icon helper may touch .innerHTML; never scan output
        self.assertEqual(src.count(".innerHTML"), 1)
        self.assertIn("s.innerHTML = ICONS[name]", src)
        self.assertIn("'Live Web Prober'", src)
        self.assertIn("jwt_active_tested", src)
        self.assertIn("bola_tested", src)
        self.assertIn("/api/triage/export-ignore", src)
        self.assertIn("f-profile", src)
        self.assertIn("f-oasturl", src)
        self.assertIn("f-authprof", src)
        # Ensure savePrefs call never stores secret fields in localStorage
        idx = src.find("savePrefs({")
        self.assertNotEqual(idx, -1)
        save_block = src[idx : src.find("});", idx)]
        for secret_key in ("authprof", "auth_profile", "headers", "cookie"):
            self.assertNotIn(secret_key, save_block)


if __name__ == "__main__":
    unittest.main()
