import os
import sys
import json
import time
import tempfile
import threading
import subprocess
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.http_client import PersistentSession, parse_cli_headers
from core.reporter import Reporter, strip_ansi
from modules.subdomains import is_valid_subdomain
from modules.headers_tech import analyze_headers_and_tech, detect_waf, audit_cookie_flags
from modules.misconfigs import run_misconfig_auditor
from modules.fuzzer import run_directory_fuzzer
from modules.templates_scanner import run_template_scanner, _eval_single_matcher
from modules.crawler import run_web_crawler
from modules.dast_scanner import run_dast_audit


class MockVulnerableHandler(BaseHTTPRequestHandler):
    """Local HTTP test server simulating headers, soft-404, crawler targets, DAST & templates."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        return

    def _send(self, status, body="", headers=None):
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        if raw and self.command != "HEAD":
            self.wfile.write(raw)

    def do_HEAD(self):
        self._send(200, "", {"Server": "Apache/2.4.49", "Content-Type": "text/html"})

    def do_OPTIONS(self):
        self._send(200, "", {"Allow": "GET, POST, OPTIONS"})

    def do_TRACE(self):
        self._send(405, "Method Not Allowed", {"Content-Type": "text/plain"})

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query, keep_blank_values=True)
        origin = self.headers.get("Origin", "")

        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/home")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if path == "/home":
            cors_hdrs = {
                "Content-Type": "text/html",
                "Server": "Apache/2.4.49",
                "X-Powered-By": "PHP/8.1.2",
                "Set-Cookie": "sessionid=abc123; Path=/",
                "CF-RAY": "mock-cf-ray",
            }
            if origin == "null":
                cors_hdrs["Access-Control-Allow-Origin"] = "null"
                cors_hdrs["Access-Control-Allow-Credentials"] = "true"
            html = """<!doctype html><html><head>
            <script src="/static/jquery-3.4.1.min.js"></script>
            <script src="/static/app.js"></script>
            </head><body>
            <a href="/item?id=1">Item</a>
            <a href="/go?next=/home">Go</a>
            <form method="POST" action="/login">
              <input type="text" name="username">
              <textarea name="bio"></textarea>
            </form>
            </body></html>"""
            self._send(200, html, cors_hdrs)
            return

        if path == "/static/app.js":
            self._send(200, 'fetch("/api/v2/users");', {"Content-Type": "application/javascript"})
            return

        if path == "/static/app.js.map":
            self._send(
                200,
                json.dumps({"version": 3, "sources": ["src/app.ts"], "mappings": "AAAA"}),
                {"Content-Type": "application/json"},
            )
            return

        if path == "/.env":
            self._send(200, "DB_PASSWORD=supersecret_test_value\nAPP_KEY=12345", {"Content-Type": "text/plain"})
            return

        # Redirects back to /login -> MUST NOT trigger Open Redirect template false positive
        if path == "/redirect":
            self._send(302, "", {"Location": "/login"})
            return

        if path == "/go":
            nxt = qs.get("next", ["/home"])[0]
            self._send(302, "", {"Location": nxt})
            return

        if path == "/item":
            item_id = qs.get("id", ["1"])[0]
            if "'" in item_id:
                self._send(500, "You have an error in your SQL syntax; check MySQL manual", {"Content-Type": "text/html"})
            else:
                self._send(200, f"<html><body>Item: {item_id}</body></html>", {"Content-Type": "text/html"})
            return

        if path == "/admin":
            auth = self.headers.get("Authorization", "")
            if auth == "Bearer secret-token":
                self._send(200, "<html>Admin Dashboard Ready</html>", {"Content-Type": "text/html"})
            else:
                self._send(401, "Unauthorized", {"Content-Type": "text/plain"})
            return

        if path == "/auth-echo":
            self._send(
                200,
                json.dumps({
                    "auth": self.headers.get("Authorization"),
                    "cookie": self.headers.get("Cookie"),
                }),
                {"Content-Type": "application/json"},
            )
            return

        # Soft-404 catch-all reflecting requested path
        soft_body = f"<html><body>Soft 404 Page Not Found for {path} (template fallback)</body></html>"
        self._send(200, soft_body, {"Content-Type": "text/html"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        raw_body = self.rfile.read(length).decode("utf-8", errors="ignore")
        form = parse_qs(raw_body, keep_blank_values=True)
        if self.path == "/login":
            bio = form.get("bio", [""])[0]
            self._send(200, f"<html><body>Bio saved: {bio}</body></html>", {"Content-Type": "text/html"})
            return
        self._send(404, "Not found")


class WebSentinelTestSuite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), MockVulnerableHandler)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_subdomain_validation(self):
        self.assertTrue(is_valid_subdomain("api.example.com", "example.com"))
        self.assertTrue(is_valid_subdomain("example.com", "example.com"))
        self.assertFalse(is_valid_subdomain("evilexample.com", "example.com"))
        self.assertFalse(is_valid_subdomain("*.example.com", "example.com"))

    def test_session_headers_cookie_redirects_and_delay(self):
        hdrs = parse_cli_headers(["Authorization: Bearer secret-token"], "sid=xyz")
        with PersistentSession(default_headers=hdrs, delay=0.05, follow_redirects=True) as sess:
            t0 = time.monotonic()
            r1 = sess.request("GET", f"{self.base_url}/auth-echo")
            r2 = sess.request("GET", f"{self.base_url}/")
            elapsed = time.monotonic() - t0

        data = json.loads(r1["body"])
        self.assertEqual(data["auth"], "Bearer secret-token")
        self.assertEqual(data["cookie"], "sid=xyz")
        self.assertEqual(r2["status"], 200)
        self.assertTrue(r2["url"].endswith("/home"))
        self.assertGreaterEqual(elapsed, 0.04)

    def test_headers_waf_cookies_and_versions(self):
        with PersistentSession(follow_redirects=True) as sess:
            res = analyze_headers_and_tech(self.base_url, session=sess)
        self.assertIn("Cloudflare", res["waf_detected"])
        self.assertEqual(res["detected_packages"].get("jquery"), "3.4.1")
        self.assertEqual(res["banner_versions"].get("Apache"), "2.4.49")
        self.assertTrue(len(res["cookie_issues"]) >= 1)
        self.assertIn("HttpOnly", res["cookie_issues"][0]["missing_flags"])
        self.assertEqual(detect_waf({"cf-ray": "abc"}, ""), ["Cloudflare"])
        self.assertEqual(audit_cookie_flags(["a=1; HttpOnly; Secure; SameSite=Lax"]), [])

    def test_misconfig_auditor(self):
        with PersistentSession(follow_redirects=True) as sess:
            res = run_misconfig_auditor(self.base_url, session=sess)
        self.assertTrue(res["cors"]["vulnerable"])
        self.assertEqual(res["cors"]["severity"], "HIGH")
        self.assertTrue(res["clickjacking"]["vulnerable"])

    def test_fuzzer_soft_404_calibration(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as wl:
            wl.write("/.env\n/admin\n/does-not-exist-one\n/does-not-exist-two\n")
            wl_path = wl.name
        try:
            with PersistentSession(default_headers={"Authorization": "Bearer secret-token"}) as sess:
                res = run_directory_fuzzer(self.base_url, custom_wordlist_path=wl_path, threads=4, session=sess)
            found_paths = [e["path"] for e in res["entries"]]
            self.assertIn("/.env", found_paths)
            self.assertIn("/admin", found_paths)
            self.assertNotIn("/does-not-exist-one", found_paths)
            self.assertNotIn("/does-not-exist-two", found_paths)
        finally:
            os.remove(wl_path)

    def test_template_scanner_and_header_matcher(self):
        res = run_template_scanner(self.base_url, threads=4)
        ids = [f["id"] for f in res["findings"]]
        self.assertIn("env_file_leak", ids)
        # /redirect goes to /login, so open_redirect_check MUST NOT false positive
        self.assertNotIn("open_redirect_check", ids)

        fake_resp = {
            "status": 302,
            "headers": {"Location": "https://ws-redirect-check.example/abc"},
            "headers_lower": {"location": "https://ws-redirect-check.example/abc"},
            "body": "",
        }
        self.assertTrue(
            _eval_single_matcher(
                fake_resp,
                {"type": "header", "header": "location", "regex": [r"^https?://ws-redirect-check\.example"]},
            )
        )
        self.assertFalse(
            _eval_single_matcher(fake_resp, {"type": "status", "values": [302], "negative": True})
        )

    def test_crawler_and_correlated_dast(self):
        c_res = run_web_crawler(self.base_url, max_pages=10)
        self.assertIn("id", c_res["parameters"])
        self.assertIn("bio", c_res["parameters"])
        self.assertTrue(any("/api/v2/users" in ep for ep in c_res["endpoints"]))
        self.assertEqual(len(c_res["exposed_sourcemaps"]), 1)
        self.assertTrue(c_res["exposed_sourcemaps"][0]["url"].endswith("/static/app.js.map"))

        d_res = run_dast_audit(
            self.base_url,
            discovered_params=c_res["parameters"],
            discovered_endpoints=c_res["parameterized_endpoints"],
            discovered_forms=c_res["forms"],
        )
        types = {f["type"] for f in d_res["findings"]}
        self.assertIn("SQL Injection (Error-Based)", types)
        self.assertIn("Reflected Cross-Site Scripting (XSS)", types)
        self.assertIn("Open Redirect", types)

    def test_reporter_escaping_and_formats(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            rep = Reporter(target="test.local")
            rep.add_result(
                "DAST Injection Audit",
                {
                    "findings": [
                        {
                            "severity": "HIGH",
                            "type": "Reflected XSS",
                            "url": "http://test.local/?q=<script>alert(1)</script>",
                            "evidence": 'Reflected \x1b[91mwsntnl<"\'789>\x1b[0m',
                        }
                    ]
                },
            )
            md_path = rep.save_markdown(output_dir=tmpdir)
            json_path = rep.save_json(output_dir=tmpdir)
            html_path = rep.save_html(output_dir=tmpdir)

            self.assertTrue(os.path.exists(md_path))
            self.assertTrue(os.path.exists(json_path))
            self.assertTrue(os.path.exists(html_path))

            with open(html_path, encoding="utf-8") as f:
                html_content = f.read()
            self.assertNotIn("<script>alert(1)</script>", html_content)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_content)
            self.assertEqual(strip_ansi("\x1b[91mHIGH\x1b[0m"), "HIGH")

    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cmd = [
                sys.executable,
                os.path.join(ROOT_DIR, "sentinel.py"),
                "-t",
                self.base_url,
                "-m",
                "3,4,5,6,7,9",
                "-H",
                "Authorization: Bearer secret-token",
                "--cookie",
                "sid=test",
                "--threads",
                "4",
                "--timeout",
                "3",
                "-o",
                tmpdir,
                "--format",
                "all",
            ]
            # Decode child output as UTF-8: Web-Sentinel forces UTF-8 stdout (box glyphs,
            # emoji), which a cp1252 default would fail to decode on Windows.
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=60)
            self.assertEqual(proc.returncode, 0, msg=(proc.stderr or "") + (proc.stdout or ""))
            files = os.listdir(tmpdir)
            self.assertTrue(any(f.endswith(".md") for f in files))
            self.assertTrue(any(f.endswith(".json") for f in files))
            self.assertTrue(any(f.endswith(".html") for f in files))
            self.assertTrue(any(f.endswith(".sarif") for f in files))


if __name__ == "__main__":
    unittest.main()
