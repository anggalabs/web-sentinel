"""
Unified URL scope, structured program scope policies (--scope-file),
exclusion matching, and target cleaning utilities.

Used consistently by CLI, Subdomain Recon, Live Prober, Web Crawler, DAST, and Web Dashboard.
"""

import fnmatch
import json
import os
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


def _match_host_rule(host: str, rule: str) -> bool:
    """Match a hostname against a host rule (exact, '*.example.com', or glob)."""
    h = (host or "").strip().lower().rstrip(".")
    r = (rule or "").strip().lower().rstrip(".")
    if not h or not r:
        return False
    if r.startswith("*."):
        suffix = r[2:]
        return h == suffix or h.endswith("." + suffix)
    if any(ch in r for ch in ("*", "?", "[")):
        return fnmatch.fnmatch(h, r)
    return h == r


def _rule_kind(rule: str) -> str:
    """Classify a scope rule as 'url', 'path', or 'host'."""
    r = rule.strip()
    if r.startswith(("http://", "https://")):
        return "url"
    if r.startswith("/") or ("/" in r and not r.startswith("*.")):
        return "path"
    return "host"


def _match_url_rule(url: str, rule: str) -> bool:
    """Match a full URL against a host, path, or full URL rule."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    path = parsed.path or "/"
    kind = _rule_kind(rule)

    if kind == "host":
        return _match_host_rule(host, rule)
    if kind == "path":
        return is_excluded(url, [rule])

    rp = urlparse(rule)
    r_host = (rp.hostname or "").lower()
    if r_host and not _match_host_rule(host, r_host):
        return False
    r_path = rp.path or "/"
    if r_path in ("", "/"):
        return True
    if any(ch in r_path for ch in ("*", "?", "[")):
        return fnmatch.fnmatch(path, r_path) or fnmatch.fnmatch(url, rule)
    trimmed = r_path.rstrip("/")
    return path == trimmed or path.startswith(trimmed + "/")


class ScopePolicy:
    """HackerOne/Bugcrowd-style structured in-scope & out-of-scope policy engine."""

    def __init__(self, in_scope_rules: list = None, out_of_scope_rules: list = None):
        self.in_scope = [str(r).strip() for r in (in_scope_rules or []) if str(r).strip()]
        self.out_of_scope = [str(r).strip() for r in (out_of_scope_rules or []) if str(r).strip()]

    @property
    def active(self) -> bool:
        return bool(self.in_scope or self.out_of_scope)

    def allows_host(self, host: str) -> bool:
        """Return True if a hostname/subdomain is permitted by this scope policy."""
        clean_h = (urlparse(host).hostname if "://" in str(host) else str(host)).strip().lower().split(":", 1)[0]
        if not clean_h:
            return False
        for rule in self.out_of_scope:
            kind = _rule_kind(rule)
            if kind == "host" and _match_host_rule(clean_h, rule):
                return False
            if kind == "url":
                rp = urlparse(rule)
                if (rp.path or "/") in ("", "/") and _match_host_rule(clean_h, rp.hostname or ""):
                    return False

        host_in_rules = [r for r in self.in_scope if _rule_kind(r) in ("host", "url")]
        if host_in_rules:
            for rule in host_in_rules:
                if _rule_kind(rule) == "host" and _match_host_rule(clean_h, rule):
                    return True
                if _rule_kind(rule) == "url":
                    rp = urlparse(rule)
                    if _match_host_rule(clean_h, rp.hostname or ""):
                        return True
            return False
        return True

    def allows_url(self, url: str, extra_exclude: list = None) -> bool:
        """Return True if URL is in-scope and not matched by out_of_scope or extra_exclude."""
        if extra_exclude and is_excluded(url, extra_exclude):
            return False
        for rule in self.out_of_scope:
            if _match_url_rule(url, rule):
                return False
        if self.in_scope:
            return any(_match_url_rule(url, rule) for rule in self.in_scope)
        return True

    def path_excludes(self) -> list:
        """Return path/URL out-of-scope patterns suitable for passing to crawler exclude lists."""
        return [r for r in self.out_of_scope if _rule_kind(r) in ("path", "url")]

    def summary(self) -> dict:
        return {
            "in_scope": list(self.in_scope),
            "out_of_scope": list(self.out_of_scope),
        }


def parse_scope_text(text: str) -> ScopePolicy:
    """Parse scope policy from JSON (`{in_scope, out_of_scope}`) or HackerOne-style line text.

    Line format:
      *.example.com              -> in_scope
      https://api.example.com/v2 -> in_scope
      !staging.example.com       -> out_of_scope (also supports `- rule`)
      !/admin/delete*            -> out_of_scope path
      # comments ignored
    """
    stripped = (text or "").strip()
    if not stripped:
        return ScopePolicy()
    if stripped.startswith("{"):
        data = json.loads(stripped)
        if not isinstance(data, dict):
            raise ValueError("File scope JSON harus berupa objek dengan field 'in_scope' / 'out_of_scope'.")
        return ScopePolicy(
            in_scope_rules=data.get("in_scope") or [],
            out_of_scope_rules=data.get("out_of_scope") or [],
        )
    inc, exc = [], []
    for raw_line in stripped.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("!"):
            rule = line[1:].strip()
            if rule:
                exc.append(rule)
        elif line.startswith("- "):
            rule = line[2:].strip()
            if rule:
                exc.append(rule)
        elif line.startswith("+ "):
            rule = line[2:].strip()
            if rule:
                inc.append(rule)
        else:
            inc.append(line)
    return ScopePolicy(in_scope_rules=inc, out_of_scope_rules=exc)


def load_scope_file(path_or_text: str) -> ScopePolicy:
    """Load a ScopePolicy from a local file path (JSON or line-based text)."""
    if not path_or_text:
        return ScopePolicy()
    raw = str(path_or_text).strip()
    if not raw:
        return ScopePolicy()
    if "\n" in raw or raw.startswith("{"):
        return parse_scope_text(raw)
    path = os.path.expanduser(raw)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File scope tidak ditemukan: {path_or_text}")
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        return parse_scope_text(fh.read())
