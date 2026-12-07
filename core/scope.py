"""
Unified URL scope, exclusion matching, and target cleaning utilities.
Used consistently by CLI, Web Crawler, DAST, and Web Dashboard.
"""

import fnmatch
from urllib.parse import urlparse

from core.http_client import normalize_url


def clean_target(target_input: str) -> tuple:
    """Extract hostname and normalized URL safely."""
    url = normalize_url(target_input)
    parsed = urlparse(url)
    domain = parsed.hostname or parsed.path.split("/")[0]
    return domain, url


def is_excluded(url: str, exclude: list) -> bool:
    """Return True if url matches any --exclude pattern.

    Supports:
    - Glob patterns on path or full URL (e.g. '/admin/delete*', '*/logout*', 'https://a.com/x/*')
    - Exact path or directory prefix without wildcards (e.g. '/logout' matches '/logout' and '/logout/now',
      but NOT '/logout-info' and never accidentally matches everything via empty strip).
    """
    if not exclude:
        return False

    parsed = urlparse(url)
    path = parsed.path or "/"

    for raw_pat in exclude:
        pat = str(raw_pat or "").strip()
        if not pat:
            continue

        if any(ch in pat for ch in ("*", "?", "[")):
            if fnmatch.fnmatch(path, pat) or fnmatch.fnmatch(url, pat):
                return True
        else:
            if pat.startswith(("http://", "https://")):
                if url == pat or url.startswith(pat.rstrip("/") + "/"):
                    return True
                continue

            norm_pat = pat if pat.startswith("/") else "/" + pat
            if norm_pat == "/":
                if path == "/":
                    return True
            else:
                trimmed = norm_pat.rstrip("/")
                if path == trimmed or path.startswith(trimmed + "/"):
                    return True
    return False


def in_scope(url: str, exclude: list) -> bool:
    """Return True if url is allowed (not excluded)."""
    return not is_excluded(url, exclude)
