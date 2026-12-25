"""Offline tests for the crAPI critical-capture benchmark scoring and gate.

Covers severity-band (critical / high+critical) Precision/Recall/F1 math
including misses and triggered traps, the ``--min-critical-recall`` CLI
gate, and the deterministic offline crAPI replica suite. No Docker, no
internet, no live target is contacted.
"""

import contextlib
import io
import os
import sys
import unittest
from unittest import mock

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from benchmarks import realworld_benchmark as bench  # noqa: E402
from modules import dast_scanner  # noqa: E402


def _fake_result(critical_recall):
    band = {
        "true_positives": 1,
        "false_negatives": 1,
        "expected_total": 2,
        "false_positives_on_traps": 0,
        "traps_total": 1,
        "true_negatives_on_traps": 1,
        "precision_pct": 100.0,
        "recall_pct": critical_recall,
        "f1_pct": critical_recall,
    }
    return {
        "duration_s": 0.01,
        "mode": "offline-replica",
        "metrics": {
            "true_positives": 9,
            "false_negatives": 1,
            "expected_total": 10,
            "false_positives_on_traps": 0,
            "traps_total": 4,
            "precision_pct": 100.0,
            "recall_pct": 90.0,
            "f1_pct": 94.74,
            "trap_suppression_pct": 100.0,
            "critical": band,
            "critical_recall_pct": critical_recall,
            "high_critical": dict(band),
        },
        "suites": [],
    }


class CriticalScoringTests(unittest.TestCase):
    def test_critical_band_counts_miss_and_triggered_trap(self):
        expected = [
            ("crit_hit", "Module 9", True, "CRITICAL"),
            ("crit_miss", "Module 12", False, "CRITICAL"),
            ("high_hit", "Module 12", True, "HIGH"),
            ("medium_miss", "Module 4", False, "MEDIUM"),
        ]
        traps = [
            ("trap_crit_fired", "Module 9", True, "CRITICAL"),
            ("trap_high_quiet", "Module 12", False, "HIGH"),
        ]
        crit = bench._severity_metrics(expected, traps, ("CRITICAL",))
        self.assertEqual(crit["true_positives"], 1)
        self.assertEqual(crit["false_negatives"], 1)
        self.assertEqual(crit["expected_total"], 2)
        self.assertEqual(crit["false_positives_on_traps"], 1)
        self.assertEqual(crit["precision_pct"], 50.0)
        self.assertEqual(crit["recall_pct"], 50.0)
        self.assertEqual(crit["f1_pct"], 50.0)

        high_crit = bench._severity_metrics(expected, traps, ("CRITICAL", "HIGH"))
        self.assertEqual(high_crit["true_positives"], 2)
        self.assertEqual(high_crit["false_negatives"], 1)
        self.assertEqual(high_crit["expected_total"], 3)
        self.assertEqual(high_crit["false_positives_on_traps"], 1)
        self.assertEqual(high_crit["precision_pct"], 66.67)
        self.assertEqual(high_crit["recall_pct"], 66.67)
        self.assertEqual(high_crit["f1_pct"], 66.67)

    def test_empty_and_all_missed_critical_bands(self):
        empty = bench._severity_metrics(
            [("high_hit", "Module 12", True, "HIGH")], [], ("CRITICAL",)
        )
        self.assertEqual(empty["expected_total"], 0)
        self.assertEqual(empty["recall_pct"], 100.0)
        self.assertEqual(empty["precision_pct"], 100.0)

        missed = bench._severity_metrics(
            [("crit_miss", "Module 9", False, "CRITICAL")],
            [("trap_quiet", "Module 9", False, "CRITICAL")],
            ("CRITICAL",),
        )
        self.assertEqual(missed["recall_pct"], 0.0)
        self.assertEqual(missed["precision_pct"], 0.0)
        self.assertEqual(missed["f1_pct"], 0.0)

    def test_score_suite_json_carries_severity_and_bands(self):
        scored = bench._score_suite(
            "crapi", "offline-replica", "http://127.0.0.1:1",
            [("crit_hit", "Module 9", True, "CRITICAL"),
             ("legacy_case", "Module 4", True)],
            [("trap_crit", "Module 9", False, "CRITICAL")],
            findings=[], coverage={}, duration_s=0.01,
        )
        self.assertEqual(scored["expected_cases"][0]["severity"], "CRITICAL")
        self.assertEqual(scored["expected_cases"][1]["severity"], "UNSPECIFIED")
        self.assertEqual(scored["trap_cases"][0]["severity"], "CRITICAL")
        self.assertEqual(scored["metrics"]["critical_recall_pct"], 100.0)
        self.assertEqual(scored["metrics"]["critical"]["expected_total"], 1)
        self.assertEqual(scored["metrics"]["high_critical"]["expected_total"], 1)


class CriticalRecallGateTests(unittest.TestCase):
    def _run_main(self, critical_recall, argv):
        with mock.patch.object(
            bench, "run_realworld_benchmark", return_value=_fake_result(critical_recall)
        ):
            with contextlib.redirect_stdout(io.StringIO()):
                return bench.main(argv)

    def test_gate_fails_below_min_critical_recall(self):
        code = self._run_main(
            50.0,
            ["--suite", "crapi", "--min-precision", "90", "--min-recall", "85",
             "--min-critical-recall", "80", "--no-color", "-q"],
        )
        self.assertEqual(code, 2)

    def test_gate_passes_at_min_critical_recall(self):
        code = self._run_main(
            80.0,
            ["--suite", "crapi", "--min-precision", "90", "--min-recall", "85",
             "--min-critical-recall", "80", "--no-color", "-q"],
        )
        self.assertEqual(code, 0)

    def test_gate_rejects_out_of_range_percentage(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                bench.main(["--suite", "crapi", "--min-critical-recall", "101"])
        self.assertEqual(ctx.exception.code, 2)

    def test_help_documents_live_crapi_and_gate(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                bench.main(["--help"])
        self.assertEqual(ctx.exception.code, 0)
        help_text = out.getvalue()
        self.assertIn("--min-critical-recall", help_text)
        self.assertIn("--suite crapi", help_text)
        self.assertIn("never starts Docker", help_text)
        self.assertIn("--auth-profile-secondary", help_text)


class OfflineCrApiSuiteTests(unittest.TestCase):
    def test_offline_crapi_suite_meets_critical_threshold(self):
        res = bench.run_realworld_benchmark(
            suite="crapi", timeout=5.0, threads=4, verbose=False
        )
        self.assertEqual(res["mode"], "offline-replica")
        metrics = res["metrics"]
        # Honest offline bar: the deterministic replica must be captured
        # completely, including every critical case.
        self.assertEqual(metrics["precision_pct"], 100.0, res)
        self.assertEqual(metrics["recall_pct"], 100.0, res)
        self.assertEqual(metrics["f1_pct"], 100.0, res)
        self.assertEqual(metrics["trap_suppression_pct"], 100.0, res)
        self.assertEqual(metrics["critical_recall_pct"], 100.0, res)
        self.assertEqual(metrics["critical"]["precision_pct"], 100.0, res)
        self.assertEqual(metrics["critical"]["f1_pct"], 100.0, res)
        self.assertGreaterEqual(metrics["critical"]["expected_total"], 3)
        self.assertGreaterEqual(metrics["critical"]["traps_total"], 1)
        self.assertEqual(metrics["high_critical"]["recall_pct"], 100.0, res)

        suite = res["suites"][0]
        self.assertEqual(suite["suite"], "crapi")
        self.assertEqual(suite["metrics"]["critical"], metrics["critical"])
        case_ids = {c["id"] for c in suite["expected_cases"]}
        core_ids = {
            "openapi_spec_discovery",
            "cross_account_vehicle_bola",
            "cross_account_order_bola",
            "admin_put_bfla_confirmed",
            "order_update_bfla_mass_assignment_surface",
            "excessive_data_exposure_bopla",
            "post_logout_token_replay",
            "jwt_signature_bypass_accepted",
            "mechanic_search_injection_error_based",
            "avatar_fetch_ssrf_cloud_metadata",
        }
        self.assertTrue(core_ids.issubset(case_ids), case_ids)
        # Detector-dependent cases are scored exactly when the scanner
        # build ships the corresponding checker.
        for checker, case_id in (
            ("test_vector_mass_assignment", "mass_assignment_unrestricted_field_binding"),
            ("test_vector_prototype_pollution", "prototype_pollution_json_merge"),
            ("test_vector_file_upload", "unrestricted_file_upload_picture"),
        ):
            self.assertEqual(hasattr(dast_scanner, checker), case_id in case_ids, case_id)
        critical_ids = {
            c["id"] for c in suite["expected_cases"] if c["severity"] == "CRITICAL"
        }
        self.assertEqual(
            critical_ids,
            {
                "jwt_signature_bypass_accepted",
                "mechanic_search_injection_error_based",
                "avatar_fetch_ssrf_cloud_metadata",
            },
        )
        self.assertTrue(all(c["detected"] for c in suite["expected_cases"]), suite)
        self.assertTrue(
            all(not c["false_positive"] for c in suite["trap_cases"]), suite
        )


if __name__ == "__main__":
    unittest.main()
