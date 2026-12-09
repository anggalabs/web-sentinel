"""Unit tests for Web-Sentinel's responsive terminal UI, grouped CLI --help, and output controls."""

import io
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from core.config import VERSION
from core.ui import (
    ANSI_REGEX,
    Colors,
    banner,
    configure_ui,
    print_audit_summary,
    print_danger,
    print_header,
    print_info,
    print_kv_panel,
    print_success,
    print_table,
    reset_ui_config,
    severity_badge,
    strip_ansi,
    truncate_visible,
    use_color,
    visible_len,
)
from sentinel import MODULE_CATALOG, build_arg_parser


class CliUiTests(unittest.TestCase):
    def tearDown(self):
        reset_ui_config()

    def test_responsive_table_respects_narrow_and_wide_widths(self):
        headers = ["Severity", "Status", "Vulnerability Name", "URL"]
        rows = [
            ["CRITICAL", "MISSING", "Spring Boot Actuator Diagnostic Endpoints Exposure", "https://api.example.com/actuator/metrics?verbose=true&format=json"],
            ["HIGH", "200", "Exposed Environment File", "https://api.example.com/.env.production"],
        ]
        for width in (56, 72, 96):
            configure_ui(no_color=True, quiet=False, width=width)
            buf = io.StringIO()
            with redirect_stdout(buf):
                print_table(headers, rows, title="Findings")
            lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
            self.assertGreaterEqual(len(lines), 4)
            for ln in lines:
                self.assertLessEqual(
                    visible_len(ln),
                    width,
                    f"Table line exceeded width {width} ({visible_len(ln)}): {ln!r}",
                )
            # No ANSI escape codes when no_color=True
            self.assertIsNone(ANSI_REGEX.search(buf.getvalue()))

    def test_ansi_safe_truncation_and_color_env_controls(self):
        configure_ui(no_color=False, quiet=False, width=80)
        colored = f"{Colors.RED}{Colors.BOLD}CRITICAL_LONG_VALUE_TEXT{Colors.RESET}"
        clipped = truncate_visible(colored, 10)
        self.assertEqual(visible_len(clipped), 10)
        self.assertTrue(clipped.endswith(Colors.RESET))
        self.assertEqual(strip_ansi(clipped), "CRITICAL_…")

        # Severity badges emit ANSI when color is enabled
        self.assertIn("\x1b[", severity_badge("CRITICAL"))
        self.assertIn("\x1b[", severity_badge("PASS"))

        # NO_COLOR env disables ANSI automatically when no override is set
        reset_ui_config()
        with patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False):
            self.assertFalse(use_color())
            buf = io.StringIO()
            with redirect_stdout(buf):
                print_info(f"Hello {Colors.RED}World{Colors.RESET}")
            self.assertIsNone(ANSI_REGEX.search(buf.getvalue()))
            self.assertIn("Hello World", buf.getvalue())

    def test_cards_have_uniform_box_borders_across_widths(self):
        for width in (54, 92):
            configure_ui(no_color=True, quiet=False, width=width)
            buf = io.StringIO()
            with redirect_stdout(buf):
                banner(capabilities="YAML=yaml_lite (stdlib) | HTTP/2=stdlib-h1 | SPA=static")
                print_kv_panel(
                    "Scan Configuration",
                    [
                        ("Target", "api.example.com (https://api.example.com)"),
                        ("Modules", "1, 3, 4, 7, 9 (5 selected)"),
                    ],
                )
                print_audit_summary(
                    domain="api.example.com",
                    counts={"CRITICAL": 1, "HIGH": 2, "MEDIUM": 0, "LOW": 3, "INFO": 0},
                    risk_score=66,
                    duration_s=2.5,
                    telemetry={"requests": 42, "avg_latency_ms": 12.0, "errors": 0, "throttled": 0},
                    saved_files=["reports/report_api.example.com.json", "reports/report_api.example.com.html"],
                    profile="appsec",
                    workspace="acme",
                    transport="async-h1",
                )
            text = buf.getvalue()
            box_lines = [ln for ln in text.splitlines() if ln.startswith(("╭", "│", "╰"))]
            self.assertGreater(len(box_lines), 8)
            expected_w = min(width, 92)
            for ln in box_lines:
                self.assertEqual(visible_len(ln), expected_w, f"Misaligned box border at width {width}: {ln!r}")

    def test_quiet_mode_suppresses_chrome_and_emits_compact_summary(self):
        configure_ui(no_color=True, quiet=True, width=80)
        buf = io.StringIO()
        with redirect_stdout(buf):
            banner(capabilities="YAML=yaml_lite")
            print_header("MODUL 3 · Headers", step=1, total=2)
            print_info("Verbose info should be suppressed")
            print_kv_panel("Config", [("Target", "example.com")])
            print_success("Important success kept")
            print_danger("Critical error kept")
            print_audit_summary(
                domain="example.com",
                counts={"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
                risk_score=15,
                duration_s=1.0,
                telemetry={"requests": 5, "avg_latency_ms": 10.0, "errors": 0, "throttled": 0},
                saved_files=["reports/out.json"],
            )
        out = buf.getvalue()
        self.assertNotIn("WEB-SENTINEL", out)
        self.assertNotIn("MODUL 3", out)
        self.assertNotIn("Verbose info", out)
        self.assertNotIn("╭─", out)
        self.assertIn("Important success kept", out)
        self.assertIn("Critical error kept", out)
        self.assertIn("example.com | risk=15/100", out)

    def test_cli_grouped_help_and_list_modules_subprocess(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        sentinel_py = os.path.join(repo_root, "sentinel.py")

        help_text = build_arg_parser().format_help()
        self.assertIn(f"Web-Sentinel v{VERSION}", help_text)
        for group_name in (
            "Target & Scope:",
            "Modules & Scan Profile:",
            "Templates, Fuzzing & Plugins:",
            "Authentication & OAST:",
            "Performance & Network:",
            "Reporting & Branding:",
            "CI/CD Diff, Baseline & Issue Tracking:",
            "Workspaces, Monitoring & Notifications:",
            "Web Dashboard & Output:",
            "Examples:",
        ):
            self.assertIn(group_name, help_text)

        env = dict(os.environ, COLUMNS="90")
        proc = subprocess.run(
            [sys.executable, sentinel_py, "--list-modules", "--no-color"],
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIsNone(ANSI_REGEX.search(proc.stdout))
        self.assertIn(f"Web-Sentinel Audit Modules ({len(MODULE_CATALOG)})", proc.stdout)
        self.assertIn("Subdomain Enumeration", proc.stdout)
        self.assertIn("Auth & Access Control", proc.stdout)


if __name__ == "__main__":
    unittest.main()
