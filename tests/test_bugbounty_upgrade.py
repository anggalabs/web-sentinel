"""Offline unit & integration tests for Web-Sentinel Bug Bounty Engine Upgrades:
- --profile bugbounty noise filtering vs exploitable findings
- Live subdomain HTTP prober & priority scoring (modules/web_prober.py)
- HTTP-verified Subdomain Takeover fingerprinting (modules/dns_audit.py)
- Modern JS route / template literal / Next.js __NEXT_DATA__ / SourceMap sourcesContent mining
- SPA catch-all HTML suppression & content verification in directory fuzzer
- Context-aware XSS (attribute & inline <script>), Open Redirect // bypass, multi-payload LFI
- External --import-subdomains and --import-urls ingestion in sentinel.py
"""

import html
import json
import os
import sys
import tempfile
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.reporter import Reporter
from modules.crawler import run_web_crawler
from modules.dast_scanner import run_dast_audit
from modules.dns_audit import run_dns_audit
from modules.fuzzer import run_directory_fuzzer
from modules.web_prober import probe_live_web_hosts, score_web_host
import sentinel


def _fake_stripe_live() -> str:
    return "sk_" + "live_" + ("99AbCdEfGhIjKlMnOpQrStUvWxYz1234")


def _fake_gh_pat() -> str:
    return "ghp" + "_" + ("A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8")


class BountyMockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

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
        qs = parse_qs(parsed.query)

        if path == "/":
            next_json = json.dumps({
                "page": "/admin/billing",
                "props": {"stripeKey": _fake_stripe_live()},
            })
            page_html = (
                "<!doctype html><html><head><title>Bounty App</title></head><body>"
                f'<script id="__NEXT_DATA__" type="application/json">{next_json}</script>'
                '<script src="/static/bundle.js"></script>'
                "</body></html>"
            )
            self._send(200, page_html, {"Content-Type": "text/html"})
            return

        if path == "/static/bundle.js":
            js = (
                "const u = `/orders/${orderId}`;\n"
                "fetch('/checkout/summary');\n"
                "console.log('ready');\n"
            )
            self._send(200, js, {"Content-Type": "application/javascript"})
            return

        if path == "/static/bundle.js.map":
            src_code = (
                f"const token = '{_fake_gh_pat()}';\n"
                "fetch('/internal/export');\n"
            )
            smap = {
                "version": 3,
                "sources": ["src/internal.ts"],
                "mappings": "AAAA",
                "sourcesContent": [src_code],
            }
            self._send(200, json.dumps(smap), {"Content-Type": "application/json"})
            return

        if path == "/.env" or path == "/.git/HEAD":
            # SPA catch-all HTML shell -> must be suppressed by fuzzer
            self._send(
                200,
                '<!doctype html><html><head><title>SPA</title></head><body><div id="root"></div></body></html>',
                {"Content-Type": "text/html"},
            )
            return

        if path == "/.env.production":
            self._send(200, "APP_ENV=production\nDB_PASS=s3cr3tValue!\n", {"Content-Type": "text/plain"})
            return

        if path == "/attr":
            q = (qs.get("q") or [""])[0]
            # Strips 'wsntnl' & escapes < > ' but leaves double-quote " unescaped inside value="..."
            safe = q.replace("wsntnl", "").replace("<", "&lt;").replace(">", "&gt;").replace("'", "&#39;")
            self._send(200, f'<form><input name="q" value="{safe}"></form>', {"Content-Type": "text/html"})
            return

        if path == "/jsctx":
            q = (qs.get("q") or [""])[0]
            # Escapes < > " but leaves single-quote ' unescaped inside <script>
            safe = q.replace("wsntnl", "").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
            self._send(200, f"<script>var userInput = '{safe}';</script>", {"Content-Type": "text/html"})
            return

        if path == "/redir":
            nxt = (qs.get("next") or [""])[0]
            # Blocks explicit https:// prefix, but misses protocol-relative // bypass!
            if nxt.startswith("//ws-redirect-check.example"):
                self._send(302, "", {"Location": nxt})
            else:
                self._send(200, "stay local", {"Content-Type": "text/plain"})
            return

        if path == "/lfi":
            fval = (qs.get("file") or [""])[0]
            # Naive str.replace('../', '') fails against '....//' bypass
            cleaned = fval.replace("../", "")
            if cleaned == "../../../../etc/passwd" or fval.startswith("....//"):
                self._send(200, "root:x:0:0:root:/root:/bin/bash\n", {"Content-Type": "text/plain"})
            else:
                self._send(404, "not found")
            return

        self._send(404, "Not found")


class _AdminHostHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        body = b"<html><head><title>Staging Admin Portal</title></head><body>Unauthorized</body></html>"
        self.send_response(401)
        self.send_header("Server", "Spring Boot")
        self.send_header("X-Application-Context", "staging")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _CdnHostHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "https://www.example.test/")
        self.send_header("Content-Length", "0")
        self.end_headers()


class BugBountyUpgradeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), BountyMockHandler)
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

        cls.admin_srv = ThreadingHTTPServer(("127.0.0.1", 0), _AdminHostHandler)
        cls.admin_url = f"http://127.0.0.1:{cls.admin_srv.server_address[1]}"
        threading.Thread(target=cls.admin_srv.serve_forever, daemon=True).start()

        cls.cdn_srv = ThreadingHTTPServer(("127.0.0.1", 0), _CdnHostHandler)
        cls.cdn_url = f"http://127.0.0.1:{cls.cdn_srv.server_address[1]}"
        threading.Thread(target=cls.cdn_srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        for srv in (cls.server, cls.admin_srv, cls.cdn_srv):
            srv.shutdown()
            srv.server_close()

    def test_bugbounty_profile_filters_noise_and_keeps_exploitable_findings(self):
        def _populate(rep: Reporter):
            rep.add_result("Security Headers & Tech", {
                "final_url": "https://target.test",
                "missing_headers_count": 3,
                "headers_audit": {"Content-Security-Policy": "MISSING", "HSTS": "MISSING", "X-Frame-Options": "MISSING"},
                "cookie_issues": [{"cookie": "sid", "missing_flags": ["SameSite"]}],
            })
            rep.add_result("DNS & Email Security", {
                "findings": [
                    {"name": "Missing DMARC DNS Record", "severity": "LOW", "location": "target.test", "evidence": "none"},
                    {"name": "Confirmed Subdomain Takeover (GitHub Pages)", "severity": "CRITICAL", "location": "old.target.test", "evidence": "unclaimed"},
                ]
            })
            rep.add_result("Directory Fuzzer", {
                "entries": [
                    {"path": "/admin", "status": 403, "url": "https://target.test/admin"},
                    {"path": "/.env", "status": 200, "url": "https://target.test/.env"},
                ]
            })
            rep.add_result("DAST Injection Audit", {
                "findings": [{"type": "Reflected Cross-Site Scripting (XSS)", "severity": "HIGH", "url": "https://target.test/?q=1", "evidence": "reflected"}]
            })

        appsec_rep = Reporter("target.test", profile="appsec")
        _populate(appsec_rep)
        bounty_rep = Reporter("target.test", profile="bugbounty")
        _populate(bounty_rep)

        appsec_titles = [f["title"] for f in appsec_rep.extract_security_findings()]
        bounty_titles = [f["title"] for f in bounty_rep.extract_security_findings()]

        self.assertTrue(any("Security Headers" in t for t in appsec_titles))
        self.assertTrue(any("DMARC" in t for t in appsec_titles))
        self.assertFalse(any("Security Headers" in t for t in bounty_titles))
        self.assertFalse(any("DMARC" in t for t in bounty_titles))
        self.assertFalse(any("Exposed Sensitive Path: /admin" in t for t in bounty_titles))
        self.assertIn("Confirmed Subdomain Takeover (GitHub Pages)", bounty_titles)
        self.assertIn("Exposed Sensitive Path: /.env", bounty_titles)
        self.assertIn("Reflected Cross-Site Scripting (XSS)", bounty_titles)

    def test_live_web_prober_ranks_high_value_hosts_first(self):
        score_admin, tags_admin = score_web_host("staging-admin.example.test", 401, "Admin Panel", ["Spring Boot"])
        score_cdn, _ = score_web_host("autodiscover.example.test", 302, "", [], redirect_to="https://www.example.test/")
        self.assertGreater(score_admin, score_cdn)
        self.assertIn("admin", tags_admin)

        res = probe_live_web_hosts([self.cdn_url, self.admin_url], threads=2)
        self.assertEqual(res["live_count"], 2)
        self.assertEqual(res["live_services"][0]["url"], self.admin_url)
        self.assertEqual(res["live_services"][0]["title"], "Staging Admin Portal")

    def test_verified_subdomain_takeover_detection(self):
        def mock_resolver(name, rtype):
            if rtype == "CNAME" and name == "blog.ok.example":
                return {"status": 0, "answers": ["unclaimed.github.io"]}
            if rtype == "A" and name == "unclaimed.github.io":
                return {"status": 3, "answers": []}
            return {"status": 0, "answers": ["v=spf1 -all"] if rtype == "TXT" else ["ns1.ok.example", "ns2.ok.example"]}

        def mock_http(sub):
            return 404, "There isn't a GitHub Pages site here.", f"https://{sub}"

        res = run_dns_audit("ok.example", subdomains=["blog.ok.example"], resolver=mock_resolver, http_prober=mock_http)
        takeovers = [f for f in res["findings"] if "Confirmed Subdomain Takeover" in f["name"]]
        self.assertEqual(len(takeovers), 1)
        self.assertEqual(takeovers[0]["severity"], "CRITICAL")
        self.assertTrue(takeovers[0].get("poc_curl"))

    def test_crawler_nextjs_sourcemap_secrets_and_modern_js_routes(self):
        c_res = run_web_crawler(self.base_url, max_pages=5, mine_params=False)
        eps = c_res["endpoints"]
        self.assertTrue(any("/orders/1" in e for e in eps), f"Missing /orders/1 in {eps}")
        self.assertTrue(any("/checkout/summary" in e for e in eps), f"Missing /checkout/summary in {eps}")
        self.assertTrue(any("/admin/billing" in e for e in eps), f"Missing __NEXT_DATA__ route in {eps}")
        self.assertTrue(any("/internal/export" in e for e in eps), f"Missing SourceMap route in {eps}")

        sec_types = {s["type"] for s in c_res["exposed_secrets"]}
        self.assertIn("Stripe Live Secret Key", sec_types)
        self.assertIn("GitHub Token", sec_types)

    def test_fuzzer_suppresses_spa_html_fallback_on_sensitive_paths(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as wl:
            wl.write("/.env\n/.git/HEAD\n/.env.production\n/missing-path\n")
            wl_path = wl.name
        try:
            res = run_directory_fuzzer(self.base_url, custom_wordlist_path=wl_path, threads=4)
            paths = [e["path"] for e in res["entries"]]
            self.assertNotIn("/.env", paths)
            self.assertNotIn("/.git/HEAD", paths)
            self.assertIn("/.env.production", paths)
        finally:
            os.remove(wl_path)

    def test_dast_context_aware_xss_open_redirect_bypass_and_lfi(self):
        d_res = run_dast_audit(
            self.base_url,
            discovered_endpoints=[
                f"{self.base_url}/attr?q=hi",
                f"{self.base_url}/jsctx?q=hi",
                f"{self.base_url}/redir?next=/home",
                f"{self.base_url}/lfi?file=readme.txt",
            ],
            enable_blind=False,
        )
        findings = d_res["findings"]
        xss_evidences = [f["evidence"] for f in findings if "Cross-Site Scripting" in f["type"]]
        self.assertTrue(any("double-quote breakout" in e for e in xss_evidences), xss_evidences)
        self.assertTrue(any("inline <script>" in e for e in xss_evidences), xss_evidences)
        self.assertTrue(any(f["type"] == "Open Redirect" and "//ws-redirect-check.example" in f["evidence"] for f in findings))
        self.assertTrue(any(f["type"] == "Path Traversal / LFI" for f in findings))

    def test_cli_import_subdomains_and_urls(self):
        with tempfile.TemporaryDirectory() as td:
            sub_file = os.path.join(td, "subs.txt")
            url_file = os.path.join(td, "urls.txt")
            with open(sub_file, "w", encoding="utf-8") as fh:
                fh.write("api.example.com\nhttps://staging.example.com/login\nevil-other.com\n")
            with open(url_file, "w", encoding="utf-8") as fh:
                fh.write(
                    "https://api.example.com/v1/orders?order_id=9\n"
                    "https://evil-other.com/steal?id=1\n"
                )
            args = types.SimpleNamespace(
                header=[], cookie=None, proxy=None, wordlist=None,
                threads=10, timeout=5.0, delay=0.0, output=td, format="json",
                exclude=[], no_blind=False, max_sub_scan=5, max_pages=30, max_scripts=40,
                bounty=True, profile="appsec", import_subdomains=sub_file, import_urls=url_file,
            )
            ctx = sentinel.build_context("example.com", args)
            self.assertEqual(ctx.profile, "bugbounty")
            self.assertEqual(ctx.max_sub_scan, 15)
            self.assertEqual(ctx.max_pages, 60)
            self.assertIn("api.example.com", ctx.discovered_subdomains)
            self.assertIn("staging.example.com", ctx.discovered_subdomains)
            self.assertNotIn("evil-other.com", ctx.discovered_subdomains)
            self.assertIn("https://api.example.com/v1/orders?order_id=9", ctx.discovered_endpoints)
            self.assertIn("order_id", ctx.discovered_params)
            self.assertEqual(len(ctx.historical_urls), 1)


if __name__ == "__main__":
    unittest.main()
