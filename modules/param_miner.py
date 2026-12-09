"""
Parameter mining (Arjun-style): discover hidden query parameters a target processes
but does not link anywhere, then feed them into the DAST module as test vectors.

Signals (calibrated via Dynamic Baseline Diffing):
1. Canary reflection (highest confidence)
2. Status-code transition vs stable baseline (e.g. 200 -> 400/302/500)
3. Meaningful normalized body diff beyond learned dynamic jitter (re-verified)

Pure standard library with ScanThreadPool & cooperative cancellation.
"""

import uuid
from urllib.parse import urlparse
from concurrent.futures import as_completed

from core.baseline import capture_endpoint_baseline, is_meaningful_diff
from core.config import DEFAULT_TIMEOUT
from core.concurrency import ScanThreadPool, ScanCancelled
from core.http_client import PersistentSession, managed_session, normalize_url
from core.ui import print_info, print_success, Colors

CANDIDATE_PARAMS = [
    "id", "page", "q", "query", "search", "s", "keyword", "lang", "locale", "ref", "src",
    "url", "uri", "redirect", "redirect_url", "return", "returnUrl", "next", "dest", "target",
    "callback", "jsonp", "file", "filename", "path", "dir", "folder", "download", "doc", "view",
    "template", "theme", "include", "page_id", "cat", "category", "action", "do", "cmd", "exec",
    "debug", "test", "admin", "token", "key", "api_key", "apikey", "access", "user", "username",
    "email", "name", "type", "format", "output", "mode", "sort", "order", "filter", "limit",
    "offset", "start", "count", "data", "json", "xml", "html", "content", "body", "message",
    "comment", "title", "desc", "value", "code", "hash", "sig", "signature", "ts", "time",
]


def _inject(url: str, param: str, value: str) -> str:
    sep = "&" if urlparse(url).query else "?"
    return f"{url}{sep}{param}={value}"


def _probe(session, url, param, canary, baseline):
    """Return (param, signal, snippet) if canary reflects, status changes, or normalized body diffs."""
    try:
        probe_url = _inject(url, param, canary)
        resp = session.request("GET", probe_url, follow_redirects=False)
        diff = is_meaningful_diff(
            baseline,
            resp,
            min_extra_bytes=64,
            min_similarity_drop=0.08,
            probe_marker=canary,
        )
        if not diff["changed"]:
            return None

        reason = diff["reason"]
        if reason == "marker-reflected":
            return (param, "reflected", diff["evidence_snippet"])

        # Re-verify non-reflection diffs once to eliminate transient jitter FPs
        verify_resp = session.request("GET", probe_url, follow_redirects=False)
        verify_diff = is_meaningful_diff(
            baseline,
            verify_resp,
            min_extra_bytes=64,
            min_similarity_drop=0.08,
            probe_marker=canary,
        )
        if not verify_diff["changed"]:
            return None

        if verify_diff["status_changed"]:
            base_st = baseline.get("stable_status")
            new_st = verify_resp.get("status")
            return (param, f"status-change:{base_st}->{new_st}", verify_diff["evidence_snippet"])
        return (param, verify_diff["reason"], verify_diff["evidence_snippet"])
    except ScanCancelled:
        raise
    except Exception:
        pass
    return None


def mine_parameters(
    target_url: str,
    candidates: list = None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    threads: int = 15,
    cancel_event=None,
) -> dict:
    """Probe candidate parameters against target_url using 2-sample dynamic baseline calibration."""
    target_url = normalize_url(target_url)
    candidates = list(dict.fromkeys(candidates or CANDIDATE_PARAMS))
    canary = "wsmine" + uuid.uuid4().hex[:8]
    print_info(f"Mining {len(candidates)} candidate parameters on: {Colors.BOLD}{target_url}{Colors.RESET}")

    discovered = []
    baseline_volatile = False
    with managed_session(
        session,
        timeout=timeout,
        proxy_url=proxy,
        follow_redirects=False,
        cancel_event=cancel_event,
    ) as sess:
        try:
            base_probe_url = _inject(target_url, "wsbaseline" + uuid.uuid4().hex[:6], canary)
            baseline = capture_endpoint_baseline(
                sess,
                base_probe_url,
                method="GET",
                samples=2,
                follow_redirects=False,
            )
            baseline_volatile = bool(baseline.get("is_volatile", False))
            canary_in_baseline = canary in str(baseline.get("raw_sample") or "")
        except ScanCancelled:
            raise
        except Exception:
            baseline = {"ok": False}
            canary_in_baseline = False

        if canary_in_baseline:
            print_info("Target reflects arbitrary parameters; skipping reflection-based mining.")
            return {
                "candidates_tested": len(candidates),
                "discovered_count": 0,
                "discovered": [],
                "parameters": [],
                "baseline_volatile": baseline_volatile,
                "note": "target reflects any parameter",
            }

        if not baseline.get("ok"):
            print_info("Could not capture baseline response; skipping parameter mining.")
            return {
                "candidates_tested": len(candidates),
                "discovered_count": 0,
                "discovered": [],
                "parameters": [],
                "baseline_volatile": False,
                "note": "baseline unavailable",
            }

        with ScanThreadPool(max_workers=threads, cancel_event=cancel_event) as ex:
            futures = {
                ex.submit(_probe, sess, target_url, p, canary, baseline): p
                for p in candidates
            }
            for fut in as_completed(futures):
                if cancel_event is not None and cancel_event.is_set():
                    break
                try:
                    res = fut.result()
                except ScanCancelled:
                    break
                if res:
                    entry = {"param": res[0], "signal": res[1], "url": target_url}
                    if res[2]:
                        entry["evidence_snippet"] = res[2]
                    discovered.append(entry)

    discovered.sort(key=lambda d: d["param"])
    if discovered:
        print_success(
            f"Discovered {len(discovered)} hidden parameter(s): "
            f"{Colors.CYAN}{', '.join(d['param'] for d in discovered)}{Colors.RESET}"
        )
    else:
        print_info("No hidden parameters discovered.")

    return {
        "candidates_tested": len(candidates),
        "discovered_count": len(discovered),
        "discovered": discovered,
        "parameters": [d["param"] for d in discovered],
        "baseline_volatile": baseline_volatile,
    }
