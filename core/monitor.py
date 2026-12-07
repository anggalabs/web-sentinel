"""
Continuous Monitoring & Scheduled Diff Alerting Engine (Pure Standard Library).

Supports:
- One-shot `run_monitored_scan(...)`: compares a completed scan against the previous
  baseline in SQLite (SentinelStore), computes delta via core.diff.diff_findings(),
  and dispatches notifications only when new or regressed findings appear.
- Background `ScheduleRunner`: polls SentinelStore.due_schedules() inside the Web
  Dashboard and submits due jobs automatically.
- CLI `watch_targets(...)`: periodic foreground monitoring loop for `--watch <minutes>`.
"""

import time
import threading

from core.diff import diff_findings
from core.notify import Notifier
from core.storage import SentinelStore
from core.ui import print_info, print_warning, print_success


def evaluate_and_alert_diff(
    store: SentinelStore,
    domain: str,
    current_scan_id: str,
    current_findings: list,
    notify_channels: list = None,
    report_links: list = None,
    proxy: str = None,
) -> dict:
    """Compare `current_findings` against previous completed scan in `store` and alert on regressions."""
    previous = store.get_previous_scan_findings(domain, exclude_scan_id=current_scan_id)
    delta = diff_findings(previous, current_findings)
    summary = delta["summary"]

    if previous:
        print_info(
            f"Monitor diff ({domain}): +{summary['new']} baru, "
            f"{summary['regressed']} regresi, {summary['fixed']} diperbaiki."
        )
    else:
        print_info(f"Monitor baseline pertama disimpan untuk {domain} ({len(current_findings)} temuan).")

    notifier = Notifier(channels=notify_channels or [], proxy=proxy)
    if notifier.enabled() and (summary["new"] > 0 or summary["regressed"] > 0):
        notifier.send_diff_alert(domain, delta, report_links=report_links)

    return delta


class ScheduleRunner:
    """Background daemon thread that checks SQLite schedules and submits due jobs to JobManager."""

    def __init__(self, store: SentinelStore, submit_callback, poll_interval: float = 15.0):
        self.store = store
        self.submit_callback = submit_callback
        self.poll_interval = max(1.0, float(poll_interval))
        self._stop_event = threading.Event()
        self._thread = None

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="ws-scheduler", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()

    def tick(self) -> int:
        """Check for due schedules once and submit them. Returns count submitted."""
        due = self.store.due_schedules()
        submitted = 0
        for sched in due:
            try:
                job = self.submit_callback(sched)
                if job is not None:
                    self.store.update_schedule_run(sched["id"], getattr(job, "id", ""), diff_summary=None)
                    submitted += 1
            except Exception as exc:
                print_warning(f"Scheduler gagal menjalankan jadwal {sched.get('id')}: {exc}")
        return submitted

    def _loop(self):
        while not self._stop_event.wait(self.poll_interval):
            try:
                self.tick()
            except Exception:
                pass


def watch_loop(interval_minutes: int, run_once_fn, max_iterations: int = 0, stop_event: threading.Event = None):
    """Run `run_once_fn(iteration)` every `interval_minutes` until interrupted or max_iterations reached."""
    interval_sec = max(1, int(interval_minutes)) * 60
    iteration = 0
    while True:
        iteration += 1
        print_info(f"Watch mode — siklus #{iteration} dimulai...")
        run_once_fn(iteration)
        print_success(f"Watch mode — siklus #{iteration} selesai.")
        if max_iterations and iteration >= max_iterations:
            break
        print_info(f"Menunggu {interval_minutes} menit sebelum pemindaian berikutnya (Ctrl+C untuk berhenti)...")
        try:
            if stop_event is not None:
                if stop_event.wait(interval_sec):
                    break
            else:
                time.sleep(interval_sec)
        except KeyboardInterrupt:
            print_info("Watch mode dihentikan oleh pengguna.")
            break
