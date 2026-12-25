"""Integration tests: Critical Hunt CLI/profile, chaining into reports, Web UI."""

import json
import os
import tempfile
import unittest

import sentinel
from core.reporter import Reporter
from modules.api_audit import parse_openapi_spec


def _args(**overrides):
    parser = sentinel.build_arg_parser()
    args = parser.parse_args(["-t", "example.com", "--critical-hunt"])
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


class CriticalHuntIntegrationTests(unittest.TestCase):
    def test_cli_flag_and_profile_defaults(self):
        args = _args()
        self.assertTrue(args.critical_hunt)
        ctx = sentinel.build_context("example.com", args)
        self.assertEqual(ctx.profile, "critical")
        self.assertEqual(ctx.max_sub_scan, 15)
        self.assertEqual(ctx.max_pages, 60)
        self.assertEqual(ctx.template_severities, ["critical", "high"])
        self.assertTrue(ctx.template_packs)
        self.assertEqual(ctx.wordlist_profile, "quick")

    def test_profile_choice_critical(self):
        parser = sentinel.build_arg_parser()
        args = parser.parse_args(["-t", "example.com", "--profile", "critical"])
        ctx = sentinel.build_context("example.com", args)
        self.assertEqual(ctx.profile, "critical")

    def test_finalize_chains_coverage_and_reports(self):
        ctx = sentinel.build_context("example.com", _args())
        ctx.reporter.add_result("DAST Injection Audit", {"findings": [
            {"type": "Open Redirect", "severity": "MEDIUM", "confidence": "confirmed",
             "url": "https://example.com/go?next=https://evil.example", "param": "next",
             "evidence": "redirects to external host"},
        ]})
        ctx.reporter.add_result("API Security Audit", {"findings": [
            {"name": "OAuth Authorize Endpoint", "severity": "INFO", "confidence": "confirmed",
             "url": "https://example.com/oauth/authorize?response_type=code",
             "evidence": "authorize endpoint discovered"},
        ]})
        summary = sentinel.finalize_critical_hunt(ctx)
        self.assertEqual(summary["counts"]["chains"], 1)
        self.assertTrue(any("BOLA" in n and "NOT tested" in n
                            for n in summary["coverage_notes"]))
        findings = ctx.reporter.extract_security_findings()
        chains = [f for f in findings if f["module"] == "Critical Hunt"]
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["severity"], "HIGH")
        # Idempotent: a second finalize does not duplicate chains.
        sentinel.finalize_critical_hunt(ctx)
        chains = [f for f in ctx.reporter.extract_security_findings()
                  if f["module"] == "Critical Hunt"]
        self.assertEqual(len(chains), 1)
        with tempfile.TemporaryDirectory() as tmp:
            md_path = ctx.reporter.save_markdown(output_dir=tmp)
            with open(md_path, encoding="utf-8") as fh:
                md = fh.read()
            self.assertIn("Critical Hunt", md)
            json_path = ctx.reporter.save_json(output_dir=tmp)
            with open(json_path, encoding="utf-8") as fh:
                payload = json.load(fh)
            self.assertIn("Critical Hunt", payload["modules"])
            html_path = ctx.reporter.save_html(output_dir=tmp)
            with open(html_path, encoding="utf-8") as fh:
                self.assertIn("Critical Hunt", fh.read())

    def test_webui_profile_and_preset(self):
        from webui import server as webui_server

        self.assertIn("critical", webui_server.PROFILES)
        preset = [p for p in webui_server.PRESETS if p["id"] == "critical"]
        self.assertEqual(len(preset), 1)
        self.assertEqual(preset[0]["profile"], "critical")
        target, modules, options = webui_server.parse_scan_request({
            "target": "example.com", "modules": preset[0]["modules"],
            "profile": "critical", "authorized": True,
        })
        self.assertEqual(options["profile"], "critical")
        self.assertEqual(options["severity"], ["critical", "high"])
        self.assertTrue(options["template_packs"])
        self.assertEqual(options["wordlist_profile"], "quick")
        self.assertEqual(options["max_pages"], 60)

    def test_openapi_multipart_upload_vector(self):
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "t", "version": "1"},
            "paths": {"/upload": {"post": {
                "requestBody": {"content": {"multipart/form-data": {"schema": {
                    "type": "object",
                    "properties": {
                        "avatar": {"type": "string", "format": "binary"},
                        "caption": {"type": "string"},
                    },
                }}}},
                "responses": {"200": {"description": "ok"}},
            }}},
        }
        parsed = parse_openapi_spec(spec, "https://example.com")
        mp = [v for v in parsed["vectors"] if v.get("content_type") == "multipart"]
        self.assertEqual(len(mp), 1)
        self.assertEqual(mp[0]["param"], "avatar")


if __name__ == "__main__":
    unittest.main()
