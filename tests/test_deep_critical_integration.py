"""Integration tests: auth crawl/discovery/critical-checks/OAST/Nuclei wiring."""

import os
import tempfile
import unittest

import sentinel
from core.reporter import Reporter


def _args(*extra):
    parser = sentinel.build_arg_parser()
    return parser.parse_args(["-t", "example.com", *extra])


class DeepCriticalIntegrationTests(unittest.TestCase):
    def test_cli_flags_parse(self):
        args = _args("--auth-crawl", "--no-critical-checks",
                     "--oast-server", "https://oast.example.net",
                     "--oast-token-env", "MY_OAST_TOKEN",
                     "--nuclei-templates", "tpls/")
        self.assertTrue(args.auth_crawl)
        self.assertTrue(args.no_critical_checks)
        self.assertEqual(args.oast_server, "https://oast.example.net")
        self.assertEqual(args.oast_token_env, "MY_OAST_TOKEN")
        self.assertEqual(args.nuclei_templates, ["tpls/"])

    def test_critical_hunt_auto_auth_crawl_with_profile(self):
        with tempfile.TemporaryDirectory() as td:
            prof = os.path.join(td, "primary.json")
            with open(prof, "w", encoding="utf-8") as fh:
                fh.write('{"type": "bearer", "token": "test-token-value"}')
            ctx = sentinel.build_context(
                "example.com", _args("--critical-hunt", "--auth-profile", prof))
        self.assertTrue(ctx.auth_crawl)
        self.assertTrue(ctx.critical_checks)

    def test_no_auth_crawl_by_default_appsec(self):
        ctx = sentinel.build_context("example.com", _args())
        self.assertFalse(ctx.auth_crawl)

    def test_nuclei_import_wired_into_context(self):
        tpl = (
            "id: ws-test-exposure\n"
            "info:\n"
            "  name: WS Test Exposure\n"
            "  severity: high\n"
            "http:\n"
            "  - method: GET\n"
            "    path:\n"
            "      - '{{BaseURL}}/ws-test-marker'\n"
            "    matchers:\n"
            "      - type: status\n"
            "        status:\n"
            "          - 200\n"
        )
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "ws-test.yaml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(tpl)
            ctx = sentinel.build_context(
                "example.com", _args("--nuclei-templates", path))
        self.assertEqual(len(ctx.extra_templates), 1)
        self.assertEqual(ctx.nuclei_import_summary.get("imported"), 1)

    def test_critical_checks_findings_extracted_by_reporter(self):
        rep = Reporter(target="example.com")
        rep.add_result("Critical Checks", {"findings": [
            {"name": "JWT Signed With Weak Secret", "severity": "CRITICAL",
             "confidence": "confirmed", "url": "https://example.com/",
             "evidence": "weak secret s*** (len=6)"},
        ]})
        findings = rep.extract_security_findings()
        cc = [f for f in findings if f["module"] == "Critical Checks"]
        self.assertEqual(len(cc), 1)
        self.assertEqual(cc[0]["severity"], "CRITICAL")

    def test_oast_external_client_token_not_in_summary(self):
        os.environ["WS_TEST_OAST_TOKEN"] = "super-secret-token-value"
        try:
            args = _args("--oast-server", "https://oast.example.net",
                         "--oast-token-env", "WS_TEST_OAST_TOKEN")
            client = sentinel._build_oast_client(args)
        finally:
            os.environ.pop("WS_TEST_OAST_TOKEN", None)
        self.assertIsNotNone(client)
        summary = client.safe_summary()
        self.assertNotIn("super-secret-token-value", repr(summary))
        self.assertNotIn("super-secret-token-value", repr(client))
        client.close()


if __name__ == "__main__":
    unittest.main()
