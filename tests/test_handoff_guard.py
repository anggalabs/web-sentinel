"""Offline unit tests for automatic cross-agent handoff guard & hook configs."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "scripts"))

import handoff_guard


def _git(cwd: Path, *args: str) -> None:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr}")


@unittest.skipUnless(shutil.which("git"), "git binary is required for handoff guard tests")
class HandoffGuardTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self._tmp.name)
        _git(self.repo, "init")
        _git(self.repo, "config", "user.email", "test@example.local")
        _git(self.repo, "config", "user.name", "Tester")
        (self.repo / "HANDOFF.md").write_text("# HANDOFF\n- clean\n", encoding="utf-8")
        (self.repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-m", "init")

    def tearDown(self):
        self._tmp.cleanup()

    def test_clean_repo_allows_all_runtimes(self):
        for runtime in ("antigravity", "claude", "gemini-cli"):
            self.assertEqual(handoff_guard.evaluate_hook(runtime, {}, self.repo), {})

    def test_ignored_runtime_artifacts_do_not_trigger_handoff(self):
        (self.repo / "reports").mkdir(exist_ok=True)
        (self.repo / "reports" / "scan.json").write_text("{}", encoding="utf-8")
        self.assertEqual(handoff_guard.evaluate_hook("claude", {}, self.repo), {})

    def test_code_change_without_handoff_blocks_each_runtime_with_expected_schema(self):
        (self.repo / "app.py").write_text("print('changed')\n", encoding="utf-8")
        agy = handoff_guard.evaluate_hook("antigravity", {"terminationReason": "NO_TOOL_CALL"}, self.repo)
        claude = handoff_guard.evaluate_hook("claude", {}, self.repo)
        gemini = handoff_guard.evaluate_hook("gemini-cli", {}, self.repo)

        self.assertEqual(agy.get("decision"), "continue")
        self.assertEqual(claude.get("decision"), "block")
        self.assertEqual(gemini.get("decision"), "deny")
        self.assertIn("HANDOFF.md", agy.get("reason", ""))

    def test_updated_handoff_newer_than_code_allows_stop(self):
        app_path = self.repo / "app.py"
        handoff_path = self.repo / "HANDOFF.md"
        app_path.write_text("print('changed')\n", encoding="utf-8")
        handoff_path.write_text("# HANDOFF\n- updated app.py\n", encoding="utf-8")

        now = app_path.stat().st_mtime
        os.utime(app_path, (now - 10, now - 10))
        os.utime(handoff_path, (now, now))

        self.assertEqual(handoff_guard.evaluate_hook("antigravity", {}, self.repo), {})
        self.assertEqual(handoff_guard.evaluate_hook("claude", {}, self.repo), {})
        self.assertEqual(handoff_guard.evaluate_hook("gemini-cli", {}, self.repo), {})

    def test_newer_code_edit_after_handoff_reprompts(self):
        app_path = self.repo / "app.py"
        handoff_path = self.repo / "HANDOFF.md"
        handoff_path.write_text("# HANDOFF\n- first update\n", encoding="utf-8")
        app_path.write_text("print('second edit')\n", encoding="utf-8")

        now = handoff_path.stat().st_mtime
        os.utime(handoff_path, (now - 10, now - 10))
        os.utime(app_path, (now, now))

        res = handoff_guard.evaluate_hook("claude", {}, self.repo)
        self.assertEqual(res.get("decision"), "block")
        self.assertIn("app.py", res.get("reason", ""))

    def test_handoff_line_cap_enforced(self):
        handoff_path = self.repo / "HANDOFF.md"
        handoff_path.write_text("\n".join(f"line {i}" for i in range(70)), encoding="utf-8")
        res = handoff_guard.evaluate_hook("antigravity", {}, self.repo)
        self.assertEqual(res.get("decision"), "continue")
        self.assertIn("60", res.get("reason", ""))

    def test_loop_guards_prevent_infinite_reentry(self):
        (self.repo / "app.py").write_text("print('changed')\n", encoding="utf-8")
        self.assertEqual(
            handoff_guard.evaluate_hook("antigravity", {"continuationActive": True}, self.repo),
            {},
        )
        self.assertEqual(
            handoff_guard.evaluate_hook("antigravity", {"terminationReason": "USER_CANCELED"}, self.repo),
            {},
        )
        self.assertEqual(
            handoff_guard.evaluate_hook("claude", {"stop_hook_active": True}, self.repo),
            {},
        )
        self.assertEqual(
            handoff_guard.evaluate_hook("gemini-cli", {"stop_hook_active": True}, self.repo),
            {},
        )

    def test_hook_config_files_are_valid_json_and_point_to_guard(self):
        agy_cfg = json.loads((ROOT_DIR / ".agents" / "hooks.json").read_text(encoding="utf-8"))
        self.assertIn("handoff_guard.py", agy_cfg["auto-handoff-guard"]["Stop"][0]["command"])

        claude_cfg = json.loads((ROOT_DIR / ".claude" / "settings.json").read_text(encoding="utf-8"))
        self.assertIn("handoff_guard.py", claude_cfg["hooks"]["Stop"][0]["hooks"][0]["command"])

        gemini_cfg = json.loads((ROOT_DIR / ".gemini" / "settings.json").read_text(encoding="utf-8"))
        self.assertIn("handoff_guard.py", gemini_cfg["hooks"]["AfterAgent"][0]["hooks"][0]["command"])


if __name__ == "__main__":
    unittest.main()
