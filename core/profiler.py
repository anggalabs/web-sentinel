"""
Scan Performance & HTTP Bottleneck Profiler for Web-Sentinel (Pure Python Stdlib).

Tracks per-module wall-clock time, CPU time, HTTP request volume, bytes transferred,
retry/429 throttling deltas, and throughput (req/s), then generates actionable
optimization recommendations for large-scope scans.
"""

import threading
import time
from contextlib import contextmanager

from core.concurrency import ScanCancelled
from core.ui import Colors, print_header, print_info, print_table, print_warning, style


def _format_bytes(nbytes: int) -> str:
    n = max(0, int(nbytes or 0))
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024.0:.1f} KiB"
    return f"{n / (1024.0 * 1024.0):.2f} MiB"


class ScanProfiler:
    """Thread-safe per-module timing & HTTP telemetry profiler for a single scan."""

    def __init__(self):
        self._lock = threading.Lock()
        self.started_monotonic = time.monotonic()
        self.started_cpu = time.process_time()
        self._stages = []

    @contextmanager
    def measure(
        self,
        stage_id: str,
        label: str,
        telemetry=None,
        transport: str = "stdlib-h1",
    ):
        """Context manager recording wall/CPU time and HTTP telemetry deltas for a scan stage."""
        pre = telemetry.snapshot() if telemetry is not None else {}
        t0 = time.monotonic()
        c0 = time.process_time()
        status = "ok"
        try:
            yield
        except ScanCancelled:
            status = "cancelled"
            raise
        except Exception:
            status = "error"
            raise
        finally:
            wall_s = max(0.0, time.monotonic() - t0)
            cpu_s = max(0.0, time.process_time() - c0)
            post = telemetry.snapshot() if telemetry is not None else {}
            req_delta = max(0, int(post.get("requests", 0)) - int(pre.get("requests", 0)))
            err_delta = max(0, int(post.get("errors", 0)) - int(pre.get("errors", 0)))
            ret_delta = max(0, int(post.get("retries", 0)) - int(pre.get("retries", 0)))
            thr_delta = max(0, int(post.get("throttled", 0)) - int(pre.get("throttled", 0)))
            bytes_delta = max(0, int(post.get("bytes_read", 0)) - int(pre.get("bytes_read", 0)))
            rps = round(req_delta / max(wall_s, 0.001), 2) if req_delta else 0.0

            entry = {
                "id": str(stage_id),
                "label": str(label),
                "wall_s": round(wall_s, 3),
                "cpu_s": round(cpu_s, 3),
                "requests": req_delta,
                "errors": err_delta,
                "retries": ret_delta,
                "throttled": thr_delta,
                "bytes_read": bytes_delta,
                "rps": rps,
                "transport": str(transport or "stdlib-h1"),
                "status": status,
            }
            with self._lock:
                self._stages.append(entry)

    def _build_recommendations(self, stages: list, total_wall: float, total_reqs: int) -> list:
        recs = []
        total_thr = sum(s["throttled"] for s in stages)
        total_err = sum(s["errors"] for s in stages)
        if total_thr > 0:
            recs.append(
                f"Target memicu {total_thr}x HTTP 429 rate-limit; tambahkan --delay 0.25 atau turunkan --threads."
            )
        if total_reqs >= 20 and total_err > max(5, int(total_reqs * 0.25)):
            recs.append(
                f"Rasio error HTTP tinggi ({total_err}/{total_reqs}); periksa konektivitas, WAF, atau naikkan --timeout."
            )
        for s in stages:
            if (
                s["id"] in ("1", "7", "subscan")
                and s["transport"] != "async-h1"
                and s["requests"] >= 40
                and s["wall_s"] >= 3.0
            ):
                recs.append(
                    f"Stage '{s['label']}' mengirim {s['requests']} req ({s['wall_s']}s); gunakan --async-http untuk throughput lebih tinggi."
                )
                break
        for s in stages:
            if s["id"] == "9" and total_wall >= 5.0 and (s["wall_s"] / max(total_wall, 0.001)) >= 0.55:
                recs.append(
                    f"DAST menghabiskan {round(s['wall_s'] / total_wall * 100)}% waktu scan; gunakan --no-blind untuk CI cepat."
                )
                break
        return recs

    def summary(self) -> dict:
        """Return structured per-stage performance breakdown and bottleneck insights."""
        with self._lock:
            stages = [dict(s) for s in self._stages]

        sum_wall = sum(s["wall_s"] for s in stages)
        total_wall = round(max(sum_wall, time.monotonic() - self.started_monotonic), 3)
        total_cpu = round(max(sum(s["cpu_s"] for s in stages), time.process_time() - self.started_cpu), 3)
        total_reqs = sum(s["requests"] for s in stages)
        total_errs = sum(s["errors"] for s in stages)
        total_retries = sum(s["retries"] for s in stages)
        total_thr = sum(s["throttled"] for s in stages)
        total_bytes = sum(s["bytes_read"] for s in stages)

        denom = max(sum_wall, 0.001)
        for s in stages:
            s["pct_wall"] = round((s["wall_s"] / denom) * 100.0, 1) if sum_wall > 0 else 0.0

        slowest = max(stages, key=lambda x: x["wall_s"]) if stages else None
        heaviest = max(stages, key=lambda x: x["requests"]) if stages else None
        recs = self._build_recommendations(stages, total_wall=total_wall, total_reqs=total_reqs)

        return {
            "total_wall_s": total_wall,
            "total_cpu_s": total_cpu,
            "total_requests": total_reqs,
            "total_errors": total_errs,
            "total_retries": total_retries,
            "total_throttled": total_thr,
            "total_bytes_read": total_bytes,
            "overall_rps": round(total_reqs / max(total_wall, 0.001), 2) if total_reqs else 0.0,
            "slowest_stage": (
                {"id": slowest["id"], "label": slowest["label"], "wall_s": slowest["wall_s"], "pct_wall": slowest["pct_wall"]}
                if slowest
                else None
            ),
            "heaviest_http_stage": (
                {"id": heaviest["id"], "label": heaviest["label"], "requests": heaviest["requests"], "bytes_read": heaviest["bytes_read"]}
                if heaviest and heaviest["requests"] > 0
                else None
            ),
            "stages": stages,
            "recommendations": recs,
        }

    def print_summary(self):
        """Print a readable CLI performance profiling table and optimization hints."""
        prof = self.summary()
        stages = prof["stages"]
        if not stages:
            return
        print_header("Scan Performance Profile")
        wall_str = f"{prof['total_wall_s']}s"
        print_info(
            f"Total {style(wall_str, Colors.WHITE, Colors.BOLD)} "
            f"(CPU {prof['total_cpu_s']}s) · {prof['total_requests']} req ({prof['overall_rps']} req/s) · "
            f"{_format_bytes(prof['total_bytes_read'])}"
        )
        rows = [
            [
                s["label"],
                f"{s['wall_s']:.2f}s ({s['pct_wall']:.0f}%)",
                str(s["requests"]),
                f"{s['rps']:.1f}",
                _format_bytes(s["bytes_read"]),
                f"{s['errors']}/{s['throttled']}",
                s["transport"],
            ]
            for s in stages
        ]
        print_table(
            ["Stage / Module", "Wall Time", "Requests", "Req/s", "Data", "Err/429", "Transport"],
            rows,
        )
        for rec in prof["recommendations"]:
            print_warning(f"Profiler Hint: {rec}")
