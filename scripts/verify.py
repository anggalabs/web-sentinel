"""Cross-platform offline verification and session-handoff checker for Web-Sentinel."""

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
MAX_HANDOFF_LINES = 60
COMPILE_TARGETS = ["sentinel.py", "core", "modules", "webui", "benchmarks", "tests", "scripts"]


def _run_step(label: str, cmd: list) -> int:
    """Run a verification command in the repo root and return its exit code."""
    print(f"[*] {label}...")
    proc = subprocess.run(cmd, cwd=str(ROOT_DIR))
    if proc.returncode != 0:
        print(f"[!] Failed: {label} (exit code {proc.returncode})")
    return proc.returncode


def _check_handoff(strict: bool = False) -> int:
    """Check HANDOFF.md line budget and remind if code changed without a handoff update."""
    handoff_path = ROOT_DIR / "HANDOFF.md"
    if not handoff_path.exists():
        print("[!] HANDOFF.md is missing.")
        return 1 if strict else 0

    lines = handoff_path.read_text(encoding="utf-8").splitlines()
    line_count = len(lines)
    if line_count > MAX_HANDOFF_LINES:
        msg = f"[!] HANDOFF.md has {line_count} lines (recommended cap: <= {MAX_HANDOFF_LINES}). Trim old details."
        print(msg)
        if strict:
            return 1
    else:
        print(f"[+] HANDOFF.md line budget OK ({line_count}/{MAX_HANDOFF_LINES} lines).")

    if not (ROOT_DIR / ".git").exists():
        return 0

    git_proc = subprocess.run(
        ["git", "status", "--porcelain"],
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
    )
    if git_proc.returncode != 0:
        return 0

    changed = [line[3:].strip() for line in git_proc.stdout.splitlines() if line.strip()]
    code_changed = any(
        p.endswith((".py", ".js", ".css", ".html", ".json", ".yaml", ".yml"))
        for p in changed
    )
    handoff_touched = any(os.path.basename(p) == "HANDOFF.md" for p in changed)
    if code_changed and not handoff_touched:
        print("[*] Note: code/template changes detected in git status, and HANDOFF.md is not yet modified.")
    return 0


def main() -> int:
    """Parse arguments and run cross-platform Web-Sentinel checks."""
    parser = argparse.ArgumentParser(description="Web-Sentinel cross-platform verification helper")
    parser.add_argument("--quick", action="store_true", help="Run syntax + handoff checks only (skip unit tests)")
    parser.add_argument("--strict", action="store_true", help="Fail if HANDOFF.md is missing or exceeds line cap")
    args = parser.parse_args()

    py = sys.executable
    steps = [
        ("Syntax check (compileall)", [py, "-m", "compileall", "-q", *COMPILE_TARGETS]),
    ]
    if not args.quick:
        steps.extend([
            ("CLI version & capabilities", [py, "sentinel.py", "--version"]),
            ("Template validation", [py, "sentinel.py", "--validate-templates"]),
            ("Offline test suite (-W error::ResourceWarning)", [py, "-W", "error::ResourceWarning", "-m", "unittest", "discover", "-s", "tests", "-v"]),
        ])

    for label, cmd in steps:
        rc = _run_step(label, cmd)
        if rc != 0:
            return rc

    return _check_handoff(strict=args.strict)


if __name__ == "__main__":
    raise SystemExit(main())
