"""
Runtime capability detection for Web-Sentinel's Hybrid Core architecture.

Core always runs with zero external dependencies (Python standard library only).
Optional extras unlock HTTP/2 multiplexing (httpx), full YAML 1.2 (PyYAML), and
headless SPA browser rendering (playwright) without ever failing on ImportError.
"""

import importlib.util


def _has_module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except Exception:
        return False


def detect_capabilities() -> dict:
    """Return a dict describing available optional runtime capabilities."""
    has_yaml = _has_module("yaml")
    has_httpx = _has_module("httpx")
    has_h2 = _has_module("h2")
    has_playwright = _has_module("playwright")
    return {
        "core_stdlib": True,
        "yaml_pyyaml": has_yaml,
        "yaml_engine": "pyyaml" if has_yaml else "yaml_lite (stdlib)",
        "http2": has_httpx and has_h2,
        "httpx": has_httpx,
        "browser_spa": has_playwright,
    }


def format_capabilities_summary(caps: dict = None) -> str:
    """One-line human-readable summary of active optional extras."""
    c = caps if caps is not None else detect_capabilities()
    flags = [
        f"YAML={c['yaml_engine']}",
        f"HTTP/2={'on' if c['http2'] else 'stdlib-h1'}",
        f"SPA={'playwright' if c['browser_spa'] else 'static'}",
    ]
    return " | ".join(flags)
