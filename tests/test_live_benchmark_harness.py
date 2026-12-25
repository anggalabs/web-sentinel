"""Live-harness tests for the Juice Shop / DVWA / crAPI benchmark suites.

Covers compact summary scoring (per suite / per severity / missed expected
/ false-positive traps), ``--help`` Docker instructions, CLI mode
validation, the local-live validation mode (local replica servers scanned
through the live ``--url`` harness path, explicitly NOT upstream), and the
live scoring set against a localhost server. No Docker, no internet, no
upstream target is contacted.
"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from benchmarks import realworld_benchmark as bench  # noqa: E402


class SummaryScoringTests(unittest.TestCase):
    def test_score_suite_missed_fp_and_by_severity(self):
        scored = bench._score_suite(
            "juiceshop", "local-live", "http://127.0.0.1:9",
            [("crit_hit", "Module 9", True, "CRITICAL"),
             ("crit_miss", "Module 12", False, "CRITICAL"),
             ("high_hit", "Module 12", True, "HIGH")],
            [("trap_crit_fired", "Module 9", True, "CRITICAL"),
             ("trap_high_quiet", "Module 12", False, "HIGH")],
            findings=[], coverage={}, duration_s=0.01,
        )
        self.assertEqual(scored["mode"], "local-live")
        self.assertEqual(scored["target_kind"], "local-live-replica")
        self.assertFalse(scored["upstream_validated"])
        self.assertEqual(scored["missed_expected"], ["crit_miss"])
        self.assertEqual(scored["false_positive_traps"], ["trap_crit_fired"])
        self.assertEqual(scored["by_severity"]["CRITICAL"]["recall_pct"], 50.0)
        self.assertEqual(scored["by_severity"]["CRITICAL"]["precision_pct"], 50.0)
        self.assertEqual(scored["by_severity"]["HIGH"]["recall_pct"], 100.0)
        self.assertEqual(scored["by_severity"]["MEDIUM"]["expected_total"], 0)

    def test_build_summary_aggregates_suites_and_honesty_labels(self):
        juice = bench._score_suite(
            "juiceshop", "local-live", "http://127.0.0.1:1",
            [("a", "M", True, "CRITICAL"), ("b", "M", False, "HIGH")],
            [("t1", "M", True, "HIGH")], [], {}, 0.01,
        )
        dvwa = bench._score_suite(
            "dvwa", "local-live", "http://127.0.0.1:2",
            [("c", "M", True, "CRITICAL")],
            [("t2", "M", False, "CRITICAL")], [], {}, 0.01,
        )
        metrics = {
            "precision_pct": 75.0, "recall_pct": 66.67, "f1_pct": 70.59,
            "trap_suppression_pct": 50.0, "critical_recall_pct": 100.0,
            "true_positives": 2, "expected_total": 3,
            "false_positives_on_traps": 1, "traps_total": 2,
            "critical": juice["metrics"]["critical"],
            "high_critical": juice["metrics"]["high_critical"],
        }
        summary = bench._build_summary([juice, dvwa], "local-live", metrics)
        self.assertEqual(summary["mode"], "local-live")
        self.assertEqual(summary["target_kind"], "local-live-replica")
        self.assertFalse(summary["upstream_validated"])
        self.assertIn("not upstream", summary["note"])
        self.assertEqual(summary["missed_expected"],
                         [{"suite": "juiceshop", "id": "b"}])
        self.assertEqual(summary["false_positive_traps"],
                         [{"suite": "juiceshop", "id": "t1"}])
        self.assertEqual([s["suite"] for s in summary["per_suite"]],
                         ["juiceshop", "dvwa"])
        self.assertEqual(summary["per_suite"][0]["missed_expected"], ["b"])
        self.assertEqual(summary["by_severity"]["CRITICAL"]["expected_total"], 2)
        self.assertEqual(summary["by_severity"]["CRITICAL"]["recall_pct"], 100.0)
        self.assertEqual(summary["by_severity"]["HIGH"]["recall_pct"], 0.0)

    def test_target_kind_mapping_never_claims_upstream(self):
        self.assertEqual(bench._target_kind("offline-replica"), "offline-replica")
        self.assertEqual(bench._target_kind("local-live"), "local-live-replica")
        self.assertEqual(bench._target_kind("live"), "live-user-supplied")


class HelpAndCliTests(unittest.TestCase):
    def _help(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                bench.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        return out.getvalue()

    def test_help_documents_docker_for_all_three_apps(self):
        text = self._help()
        for needle in (
            "never starts Docker",
            "--local-live",
            "--json-summary",
            "--min-critical-recall",
            "--auth-profile-secondary",
            "docker run --rm -p 3000:3000 bkimminich/juice-shop",
            "--suite juiceshop",
            "http://127.0.0.1:3000",
            "authentication.token",
            "docker run --rm -p 4280:80 vulnerables/web-dvwa",
            "--suite dvwa",
            "http://127.0.0.1:4280",
            "docker compose up -d",
            "--suite crapi",
            "http://127.0.0.1:8888",
            "/identity/api/auth/login",
        ):
            self.assertIn(needle, text)

    def test_cli_rejects_local_live_with_url_and_url_with_all(self):
        for argv in (
            ["--local-live", "--url", "http://127.0.0.1:3000", "--suite", "juiceshop"],
            ["--url", "http://127.0.0.1:3000", "--suite", "all"],
        ):
            with contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    bench.main(argv)
            self.assertEqual(ctx.exception.code, 2)

    def test_run_benchmark_rejects_conflicting_modes(self):
        with self.assertRaises(ValueError):
            bench.run_realworld_benchmark(
                suite="juiceshop", target_url="http://127.0.0.1:3000",
                local_live=True,
            )
        with self.assertRaises(ValueError):
            bench.run_realworld_benchmark(suite="nope")

    def test_json_summary_written_and_local_live_flag_forwarded(self):
        fake = {
            "duration_s": 0.01,
            "mode": "local-live",
            "target_kind": "local-live-replica",
            "upstream_validated": False,
            "metrics": {
                "true_positives": 1, "false_negatives": 0, "expected_total": 1,
                "false_positives_on_traps": 0, "traps_total": 1,
                "precision_pct": 100.0, "recall_pct": 100.0, "f1_pct": 100.0,
                "trap_suppression_pct": 100.0, "critical_recall_pct": 100.0,
                "critical": {"recall_pct": 100.0, "precision_pct": 100.0,
                             "true_positives": 1, "expected_total": 1,
                             "false_positives_on_traps": 0, "f1_pct": 100.0},
                "high_critical": {"recall_pct": 100.0, "precision_pct": 100.0,
                                  "true_positives": 1, "expected_total": 1,
                                  "false_positives_on_traps": 0, "f1_pct": 100.0},
            },
            "summary": {"mode": "local-live", "missed_expected": [],
                        "false_positive_traps": []},
            "suites": [],
        }
        with tempfile.TemporaryDirectory() as tmpd:
            out_path = os.path.join(tmpd, "summary.json")
            with mock.patch.object(
                bench, "run_realworld_benchmark", return_value=fake
            ) as runner:
                with contextlib.redirect_stdout(io.StringIO()):
                    code = bench.main([
                        "--suite", "all", "--local-live",
                        "--min-critical-recall", "100",
                        "--json-summary", out_path, "--no-color", "-q",
                    ])
            self.assertEqual(code, 0)
            self.assertTrue(runner.call_args.kwargs["local_live"])
            with open(out_path, encoding="utf-8") as fh:
                written = json.load(fh)
            self.assertEqual(written["mode"], "local-live")
            self.assertEqual(written["missed_expected"], [])


class LocalLiveValidationTests(unittest.TestCase):
    """Local replica servers scanned via the live harness path (not upstream)."""

    def test_local_live_all_suites_complete_and_honestly_labelled(self):
        res = bench.run_realworld_benchmark(
            suite="all", local_live=True, timeout=5.0, threads=4, verbose=False
        )
        self.assertEqual(res["mode"], "local-live")
        self.assertEqual(res["target_kind"], "local-live-replica")
        self.assertFalse(res["upstream_validated"])
        m = res["metrics"]
        self.assertEqual(m["precision_pct"], 100.0, res["summary"])
        self.assertEqual(m["recall_pct"], 100.0, res["summary"])
        self.assertEqual(m["critical_recall_pct"], 100.0, res["summary"])
        self.assertEqual(m["trap_suppression_pct"], 100.0, res["summary"])
        self.assertEqual(res["summary"]["missed_expected"], [])
        self.assertEqual(res["summary"]["false_positive_traps"], [])
        self.assertEqual(
            {s["suite"]: (s["metrics"]["expected_total"], s["metrics"]["traps_total"])
             for s in res["suites"]},
            {"juiceshop": (14, 8), "crapi": (13, 4), "dvwa": (10, 4)},
        )
        self.assertEqual(
            {s["suite"]: s["metrics"]["critical"]["expected_total"]
             for s in res["suites"]},
            {"juiceshop": 3, "crapi": 3, "dvwa": 2},
        )
        for suite in res["suites"]:
            self.assertEqual(suite["mode"], "local-live")
            self.assertEqual(suite["target_kind"], "local-live-replica")
            self.assertFalse(suite["upstream_validated"])
            self.assertTrue(suite["target_url"].startswith("http://127.0.0.1:"))
            self.assertEqual(suite["missed_expected"], [])
            self.assertEqual(suite["false_positive_traps"], [])

        by_suite = {s["suite"]: {c["id"] for c in s["expected_cases"]}
                    for s in res["suites"]}
        # Characteristic Juice Shop classes beyond the original five cases.
        self.assertTrue({
            "reflected_xss_search", "cross_account_basket_bola", "b2b_order_bfla",
            "users_excessive_data_exposure", "jwt_signature_bypass_accepted",
            "profile_image_ssrf_cloud_metadata",
            "unrestricted_file_upload_complaint", "registration_mass_assignment",
            "graphql_arg_aware_user_bola",
        }.issubset(by_suite["juiceshop"]), by_suite["juiceshop"])
        # Characteristic DVWA classes beyond the original cases.
        self.assertTrue({
            "stored_xss_guestbook", "lfi_path_traversal", "open_redirect",
            "unrestricted_file_upload", "active_csrf_missing_enforcement",
        }.issubset(by_suite["dvwa"]), by_suite["dvwa"])
        trap_ids = {s["suite"]: {c["id"] for c in s["trap_cases"]}
                    for s in res["suites"]}
        self.assertIn("trap_escaped_search_xss_no_fp", trap_ids["juiceshop"])
        self.assertIn("trap_isolated_whoami_no_access_fp", trap_ids["juiceshop"])
        self.assertIn("trap_escaped_xss_no_fp", trap_ids["dvwa"])
        self.assertIn("trap_safe_sqli_param_no_fp", trap_ids["dvwa"])
        self.assertIn("trap_csrf_token_protected_no_fp", trap_ids["dvwa"])


class LiveScoringSetTests(unittest.TestCase):
    """Live --url scoring set vs replica-only ground truth, on localhost."""

    def test_live_juiceshop_excludes_replica_only_graphql_case(self):
        bench._reset_local_state("juiceshop")
        srv, url = bench._start_server(bench._JuiceShopBehavioralHandler)
        primary, secondary = bench._local_profiles("juiceshop")
        try:
            res = bench.run_juiceshop_suite(
                target_url=url, primary_profile=primary,
                secondary_profile=secondary, timeout=5.0, threads=4,
            )
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(res["mode"], "live")
        self.assertEqual(res["target_kind"], "live-user-supplied")
        self.assertFalse(res["upstream_validated"])
        case_ids = {c["id"] for c in res["expected_cases"]}
        # Upstream Juice Shop has no GraphQL surface: not scored live.
        self.assertNotIn("graphql_arg_aware_user_bola", case_ids)
        self.assertEqual(res["metrics"]["expected_total"], 13)
        self.assertEqual(res["metrics"]["recall_pct"], 100.0, res)
        self.assertEqual(res["missed_expected"], [])
        self.assertEqual(res["false_positive_traps"], [])

    def test_live_dvwa_scores_csrf_without_replica_only_trap(self):
        bench._reset_local_state("dvwa")
        srv, url = bench._start_server(bench._DvwaBehavioralHandler)
        primary, _secondary = bench._local_profiles("dvwa")
        try:
            res = bench.run_dvwa_suite(
                target_url=url, primary_profile=primary, timeout=5.0, threads=4,
            )
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(res["mode"], "live")
        case_ids = {c["id"] for c in res["expected_cases"]}
        self.assertIn("active_csrf_missing_enforcement", case_ids)
        trap_ids = {c["id"] for c in res["trap_cases"]}
        self.assertNotIn("trap_csrf_token_protected_no_fp", trap_ids)
        self.assertEqual(res["metrics"]["recall_pct"], 100.0, res)
        self.assertEqual(res["missed_expected"], [])
        self.assertEqual(res["false_positive_traps"], [])


if __name__ == "__main__":
    unittest.main()
