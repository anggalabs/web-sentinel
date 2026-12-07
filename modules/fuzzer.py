"""
Optimized Sensitive Directory & Files Fuzzing Module.
Includes Soft-404 Baseline Calibration, Smart Heuristics, Persistent Keep-Alive Sessions,
Custom Wordlists, Auth Headers/Cookies, and Upstream Proxy Support.
"""

import uuid
import hashlib
from difflib import SequenceMatcher
from urllib.parse import urljoin, urlparse
from concurrent.futures import as_completed

from core.concurrency import ScanThreadPool, check_cancelled
from core.http_client import PersistentSession, managed_session, normalize_url
from core.ui import print_info, print_success, print_warning, print_table
from core.config import BUILTIN_SENSITIVE_PATHS, DEFAULT_TIMEOUT, load_wordlist_file


def _normalize_body(body: str, path: str) -> str:
    return body.replace(path, "").replace(path.lstrip("/"), "")


def _body_digest(cleaned_body: str) -> str:
    return hashlib.sha256(cleaned_body.encode("utf-8", errors="ignore")).hexdigest()


def calibrate_soft_404(session: PersistentSession, base_url: str) -> dict:
    """
    Probe random nonexistent paths to detect custom Soft-404 pages or catch-all redirects.
    Returns calibration signatures used to suppress false positives without hiding real files.
    """
    calibration = {"200_hashes": set(), "200_samples": [], "redirect_locations": set()}

    for suffix in ("", ".html"):
        rand_path = f"/ws_calib_{uuid.uuid4().hex[:12]}{suffix}"
        probe_url = urljoin(base_url, rand_path)
        try:
            resp = session.request("GET", probe_url, follow_redirects=False)
            status = resp["status"]
            if status == 200:
                cleaned = _normalize_body(resp["body"], rand_path)
                calibration["200_hashes"].add(_body_digest(cleaned))
                calibration["200_samples"].append(cleaned[:2048])
            elif status in (301, 302, 307, 308):
                loc = resp["headers_lower"].get("location", "").strip()
                if loc:
                    loc_path = urlparse(loc).path or loc
                    calibration["redirect_locations"].add(loc_path)
        except Exception:
            pass

    return calibration


def _is_soft_404(resp: dict, path: str, calibration: dict) -> bool:
    """Check whether a response matches the baseline Soft-404 or catch-all redirect."""
    status = resp["status"]
    if status == 200 and calibration["200_hashes"]:
        cleaned = _normalize_body(resp["body"], path)
        if _body_digest(cleaned) in calibration["200_hashes"]:
            return True
        snippet = cleaned[:2048]
        for sample in calibration["200_samples"]:
            if not sample or not snippet:
                continue
            if abs(len(snippet) - len(sample)) <= max(48, int(len(sample) * 0.15)):
                if SequenceMatcher(None, sample, snippet).ratio() >= 0.88:
                    return True
    elif status in (301, 302, 307, 308) and calibration["redirect_locations"]:
        loc = resp["headers_lower"].get("location", "").strip()
        loc_path = urlparse(loc).path or loc
        if loc_path in calibration["redirect_locations"]:
            return True
    return False


def apply_heuristics(paths: list, detected_tech: list = None) -> list:
    """
    Smart Heuristics:
    Filters out irrelevant paths based on detected tech stack to optimize scan speed.
    """
    if not detected_tech:
        return paths

    tech_str = " ".join(detected_tech).lower()
    filtered = []

    is_php = any(t in tech_str for t in ["php", "wordpress", "laravel"])
    is_node = any(t in tech_str for t in ["node", "express", "next"])

    for p in paths:
        if is_node and not is_php and p.endswith(".php"):
            continue
        filtered.append(p)

    return filtered


def check_path_persistent(session: PersistentSession, base_url: str, path: str, calibration: dict = None):
    """Test a single sensitive path using persistent keep-alive session and Soft-404 filter."""
    norm_path = path if path.startswith("/") else "/" + path
    full_url = urljoin(base_url, norm_path)
    try:
        resp = session.request("GET", full_url, follow_redirects=False)
        if calibration and _is_soft_404(resp, norm_path, calibration):
            return None

        status = resp["status"]
        size = len(resp["bytes"])

        if status in (200, 301, 302, 307, 308):
            return (norm_path, status, f"{size} B", full_url)
        if status in (401, 403):
            return (norm_path, status, "Restricted", full_url)
    except Exception:
        pass
    return None


def run_directory_fuzzer(
    url: str,
    custom_wordlist_path: str = None,
    threads: int = 20,
    detected_tech: list = None,
    proxy: str = None,
    session: PersistentSession = None,
    timeout: float = DEFAULT_TIMEOUT,
    cancel_event=None,
):
    """
    Main runner for optimized sensitive file & directory fuzzer.
    Supports baseline Soft-404 calibration, custom wordlists, and proxy routing.
    """
    url = normalize_url(url)
    if not url.endswith("/"):
        url += "/"

    if custom_wordlist_path:
        loaded = load_wordlist_file(custom_wordlist_path)
        if loaded:
            print_success(f"Loaded {len(loaded)} paths from custom wordlist: {custom_wordlist_path}")
            base_paths = loaded
        else:
            print_warning(f"Could not read {custom_wordlist_path}. Falling back to built-in list.")
            base_paths = BUILTIN_SENSITIVE_PATHS
    else:
        base_paths = BUILTIN_SENSITIVE_PATHS

    optimized_paths = apply_heuristics(base_paths, detected_tech)
    if len(optimized_paths) < len(base_paths):
        print_info(f"Smart Heuristics active: Filtered {len(base_paths) - len(optimized_paths)} irrelevant paths.")

    found_entries = []
    with managed_session(session, timeout=timeout, proxy_url=proxy, follow_redirects=False) as sess:
        print_info("Calibrating baseline response for Soft-404 / catch-all detection...")
        calibration = calibrate_soft_404(sess, url)
        if calibration["200_hashes"] or calibration["redirect_locations"]:
            print_warning("Soft-404 / catch-all redirect baseline detected — noisy matches will be filtered.")

        print_info(f"Fuzzing {len(optimized_paths)} paths with Keep-Alive connection pool ({threads} threads)...")

        with ScanThreadPool(max_workers=threads, cancel_event=cancel_event) as executor:
            futures = {
                executor.submit(check_path_persistent, sess, url, p, calibration): p
                for p in optimized_paths
            }
            for future in as_completed(futures):
                if cancel_event is not None and cancel_event.is_set():
                    break
                res = future.result()
                if res:
                    path, status, size, full_url = res
                    found_entries.append(res)
                    if status == 200:
                        print_success(f"[{status}] {path} ({size}) -> {full_url}")
                    elif status in (301, 302, 307, 308):
                        print_info(f"[{status}] {path} (Redirect) -> {full_url}")
                    elif status in (401, 403):
                        print_warning(f"[{status}] {path} (Protected / Auth Required)")

    found_entries.sort(key=lambda x: x[1])

    table_rows = [[p, str(code), size, u] for p, code, size, u in found_entries]
    print("\n")
    print_table(["Path", "Status", "Size", "URL"], table_rows)

    return {
        "scanned_paths": len(optimized_paths),
        "found_count": len(found_entries),
        "findings": [f"[{code}] {p} ({u})" for p, code, size, u in found_entries],
        "entries": [
            {"path": p, "status": code, "size": size, "url": u}
            for p, code, size, u in found_entries
        ],
    }
