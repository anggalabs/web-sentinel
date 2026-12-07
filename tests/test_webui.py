"""Offline tests for the Web-Sentinel web dashboard (webui/server.py)."""

import os
import sys
import json
import time
import tempfile
import threading
import unittest
import http.client
from http.server import ThreadingHTTPServer

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from webui.server import create_server, parse_scan_request  # noqa: E402
from test_web_sentinel import MockVulnerableHandler  # noqa: E402


class WebDashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = ThreadingHTTPServer(("127.0.0.1", 0), MockVulnerableHandler)
        threading.Thread(target=cls.target.serve_forever, daemon=True).start()
        cls.target_url = f"http://127.0.0.1:{cls.target.server_address[1]}"

        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.httpd = create_server("127.0.0.1", 0, cls.tmpdir.name)
        cls.port = cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.target.shutdown()
        cls.target.server_close()
        cls.tmpdir.cleanup()

    # -- helpers ---------------------------------------------------------------
    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        hdrs = {"Host": f"127.0.0.1:{self.port}"}
        data = None
        if body is not None:
            data = json.dumps(body).encode()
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

    def scan_body(self, modules, **extra):
        body = {"target": self.target_url, "modules": modules, "threads": 4, "timeout": 3,
                "format": "all", "authorized": True}
        body.update(extra)
        return body

    def wait_for(self, job_id, timeout=60):
        deadline = time.time() + timeout
        while time.time() < deadline:
            _, job = self.get_json(f"/api/jobs/{job_id}")
            if job["status"] in ("done", "cancelled", "error"):
                return job
            time.sleep(0.2)
        self.fail(f"job {job_id} did not finish")

    # -- tests -------------------------------------------------------------------
    def test_static_and_meta(self):
        resp, raw = self.request("GET", "/")
        self.assertEqual(resp.status, 200)
        self.assertIn(b"Web-Sentinel Dashboard", raw)
        self.assertIn("script-src 'self'", resp.getheader("Content-Security-Policy"))

        resp, _ = self.request("GET", "/static/app.js")
        self.assertEqual(resp.status, 200)
        self.assertIn("javascript", resp.getheader("Content-Type"))

        resp, _ = self.request("GET", "/static/..%2fserver.py")
        self.assertEqual(resp.status, 404)

        status, meta = self.get_json("/api/meta")
        self.assertEqual(status, 200)
        self.assertEqual([m["id"] for m in meta["modules"]], [str(i) for i in range(1, 12)])
        self.assertTrue(meta["presets"])

    def test_host_header_and_csrf_protection(self):
        resp, _ = self.request("GET", "/api/meta", headers={"Host": "evil.example:80"})
        self.assertEqual(resp.status, 421)

        resp, _ = self.request("POST", "/api/jobs", body=self.scan_body(["3"]),
                               headers={"Origin": "http://evil.example"})
        self.assertEqual(resp.status, 403)

        resp, _ = self.request("POST", "/api/jobs", body=self.scan_body(["3"]),
                               headers={"Content-Type": "text/plain"})
        self.assertEqual(resp.status, 403)

    def test_request_validation(self):
        with self.assertRaises(ValueError):
            parse_scan_request({"target": "example.com", "modules": ["3"]})  # not authorized
        with self.assertRaises(ValueError):
            parse_scan_request({"target": "example.com", "modules": ["42"], "authorized": True})
        with self.assertRaises(ValueError):
            parse_scan_request({"target": "bad target with spaces", "modules": ["3"], "authorized": True})
        with self.assertRaises(ValueError):
            parse_scan_request({"target": "example.com", "modules": ["3"], "headers": ["NoColon"], "authorized": True})
        target, modules, opts = parse_scan_request(
            {"target": "example.com", "modules": ["9", "4", "3"], "headers": "Authorization: Bearer x\n", "authorized": True})
        self.assertEqual(modules, ["3", "4", "9"])  # pipeline order enforced
        self.assertEqual(opts["headers"], ["Authorization: Bearer x"])

        resp, raw = self.request("POST", "/api/jobs", body={"target": "example.com", "modules": []})
        self.assertEqual(resp.status, 400)
        self.assertIn("error", json.loads(raw))

    def test_full_scan_flow_and_reports(self):
        resp, raw = self.request("POST", "/api/jobs", body=self.scan_body(
            ["3", "4", "6", "7", "9"], headers=["Authorization: Bearer secret-token"]))
        self.assertEqual(resp.status, 201, raw)
        job_id = json.loads(raw)["id"]

        job = self.wait_for(job_id)
        self.assertEqual(job["status"], "done", job.get("error"))
        self.assertEqual(job["completed"], ["3", "4", "6", "7", "9"])
        self.assertEqual(job["options"]["auth_headers"], 1)
        self.assertNotIn("secret-token", json.dumps(job))  # auth values never echoed back

        log_text = "\n".join(job["log"]["lines"])
        self.assertIn("MODUL 3", log_text)
        self.assertIn("MODUL 9", log_text)

        results = job["results"]
        self.assertIn("Web Crawler", results["modules"])
        titles = [f["title"] for f in results["findings"]]
        self.assertTrue(any(".env" in t for t in titles), titles)
        self.assertGreaterEqual(results["counts"]["CRITICAL"], 1)

        # Incremental polling: unchanged results are not resent.
        _, again = self.get_json(f"/api/jobs/{job_id}?since={job['log']['next']}&rv={job['results_version']}")
        self.assertNotIn("results", again)
        self.assertEqual(again["log"]["lines"], [])

        self.assertEqual(len(job["saved_files"]), 4)  # md, json, html, sarif
        self.assertTrue(any(n.endswith(".sarif") for n in job["saved_files"]))
        json_name = next(n for n in job["saved_files"] if n.endswith(".json"))
        html_name = next(n for n in job["saved_files"] if n.endswith(".html"))

        _, listing = self.get_json("/api/reports")
        self.assertTrue(any(r["files"].get("json") == json_name for r in listing["reports"]))

        status, detail = self.get_json(f"/api/reports/{json_name}")
        self.assertEqual(status, 200)
        self.assertEqual(detail["results"]["counts"], results["counts"])

        resp, _ = self.request("GET", f"/reports/{html_name}")
        self.assertEqual(resp.status, 200)
        self.assertIn("sandbox", resp.getheader("Content-Security-Policy"))

        resp, _ = self.request("GET", "/reports/..%2f..%2fsentinel.py")
        self.assertEqual(resp.status, 404)
        resp, _ = self.request("GET", "/api/reports/..%2fsentinel.json")
        self.assertEqual(resp.status, 404)

    def test_cancel_scan(self):
        resp, raw = self.request("POST", "/api/jobs", body=self.scan_body(["3", "4", "5", "6", "7", "9"], format="none"))
        job_id = json.loads(raw)["id"]
        resp, _ = self.request("POST", f"/api/jobs/{job_id}/cancel", body={})
        self.assertEqual(resp.status, 200)
        job = self.wait_for(job_id)
        self.assertEqual(job["status"], "cancelled")
        self.assertLess(len(job["completed"]), 6)
        self.assertEqual(job["saved_files"], [])

    def test_report_diff_endpoint(self):
        # Write two crafted JSON reports and compare them via the diff endpoint.
        def write_report(fname, findings):
            payload = {
                "target": "diff.example", "scan_time": "2026-01-01 00:00:00",
                "modules": {"DAST Injection Audit": {"findings": findings}},
                "summary": {"aggregated_findings": findings},
            }
            with open(os.path.join(self.tmpdir.name, fname), "w", encoding="utf-8") as fh:
                json.dump(payload, fh)

        write_report("report_prev.json", [
            {"type": "Reflected Cross-Site Scripting (XSS)", "severity": "HIGH",
             "url": "http://diff.example/a", "param": "q", "method": "GET", "evidence": "x"},
        ])
        write_report("report_curr.json", [
            {"type": "SQL Injection (Error-Based)", "severity": "CRITICAL",
             "url": "http://diff.example/b", "param": "id", "method": "GET", "evidence": "y"},
        ])
        status, data = self.get_json("/api/reports/report_curr.json/diff?other=report_prev.json")
        self.assertEqual(status, 200)
        self.assertEqual(data["diff"]["summary"]["new"], 1)    # SQLi is new
        self.assertEqual(data["diff"]["summary"]["fixed"], 1)  # XSS is gone

        resp, _ = self.request("GET", "/api/reports/report_curr.json/diff")
        self.assertEqual(resp.status, 400)  # missing 'other'

    def test_sarif_download(self):
        body = self.scan_body(["3", "7"], format="sarif")
        resp, raw = self.request("POST", "/api/jobs", body=body)
        self.assertEqual(resp.status, 201, raw)
        job = self.wait_for(json.loads(raw)["id"])
        self.assertEqual(job["status"], "done")
        sarif_name = next(n for n in job["saved_files"] if n.endswith(".sarif"))
        resp, raw = self.request("GET", f"/reports/{sarif_name}")
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(raw)["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
