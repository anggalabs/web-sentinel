"""Enterprise Web Dashboard & Cross-Browser/Device Compatibility Tests."""

import json
import os
import re
import tempfile
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import urlopen

from webui.server import create_server

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(ROOT_DIR, "webui", "static")


def _check_js_delimiters_balanced(js_src: str) -> tuple:
    """Lightweight JS lexer checking (), [], {} balance while skipping strings, comments & regexes."""
    stack = []
    pairs = {")": "(", "]": "[", "}": "{"}
    i = 0
    n = len(js_src)
    line = 1
    prev_sig = ""
    while i < n:
        ch = js_src[i]
        nxt = js_src[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch == "/" and nxt == "/":
            nl = js_src.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if ch == "/" and nxt == "*":
            end = js_src.find("*/", i + 2)
            if end == -1:
                return False, f"Unclosed block comment at line {line}"
            line += js_src[i:end + 2].count("\n")
            i = end + 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            while i < n:
                c = js_src[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "\n":
                    line += 1
                if c == quote:
                    i += 1
                    break
                i += 1
            prev_sig = quote
            continue
        if ch == "/" and prev_sig in ("", "(", "[", "{", ",", ":", "=", "!", "?", "&", "|", ";", "\n"):
            # Regex literal
            i += 1
            in_cls = False
            while i < n:
                c = js_src[i]
                if c == "\\":
                    i += 2
                    continue
                if c == "[":
                    in_cls = True
                elif c == "]":
                    in_cls = False
                elif c == "/" and not in_cls:
                    i += 1
                    while i < n and js_src[i].isalpha():
                        i += 1
                    break
                elif c == "\n":
                    break
                i += 1
            prev_sig = "/"
            continue
        if ch in "([{":
            stack.append((ch, line))
            prev_sig = ch
        elif ch in ")]}":
            if not stack or stack[-1][0] != pairs[ch]:
                return False, f"Mismatched '{ch}' at line {line}"
            stack.pop()
            prev_sig = ch
        elif not ch.isspace():
            prev_sig = ch
        i += 1
    if stack:
        return False, f"Unclosed '{stack[-1][0]}' opened at line {stack[-1][1]}"
    return True, "OK"


class WebUiEnterpriseCompatTests(unittest.TestCase):
    def test_pwa_manifest_and_adaptive_shell_served_with_strict_csp(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            srv = create_server("127.0.0.1", 0, tmpdir, start_scheduler=False)
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                with urlopen(f"{base}/", timeout=10) as r:
                    html_doc = r.read().decode("utf-8")
                    csp = r.headers.get("Content-Security-Policy", "")
                self.assertIn("viewport-fit=cover", html_doc)
                self.assertIn("manifest.webmanifest", html_doc)
                self.assertIn('id="cmd-palette"', html_doc)
                self.assertIn('id="finding-drawer"', html_doc)
                self.assertIn('class="bottom-nav"', html_doc)
                self.assertIn('href="#/overview"', html_doc)
                self.assertIn('href="#/hub"', html_doc)
                self.assertIn("manifest-src 'self'", csp)
                self.assertIn("script-src 'self'", csp)
                self.assertIn("style-src 'self'", csp)

                with urlopen(f"{base}/static/manifest.webmanifest", timeout=10) as r:
                    self.assertIn("manifest+json", r.headers.get("Content-Type", ""))
                    manifest = json.loads(r.read().decode("utf-8"))
                self.assertEqual(manifest["display"], "standalone")
                self.assertEqual(manifest["start_url"], "/#/overview")
                self.assertTrue(manifest["icons"])

                with self.assertRaises(HTTPError) as ctx:
                    urlopen(f"{base}/static/..%2fserver.py", timeout=10)
                try:
                    self.assertEqual(ctx.exception.code, 404)
                finally:
                    ctx.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)

    def test_cross_browser_css_dual_theme_mobile_and_print_invariants(self):
        with open(os.path.join(STATIC_DIR, "style.css"), "r", encoding="utf-8") as fh:
            css = fh.read()
        with open(os.path.join(STATIC_DIR, "index.html"), "r", encoding="utf-8") as fh:
            html_doc = fh.read()

        # Zero external CDN assets (100% air-gapped)
        self.assertNotIn("http://", css)
        self.assertNotIn("https://", css)
        self.assertNotIn("http://", html_doc)
        self.assertNotIn("https://", html_doc)

        # Dual theme, dvh, safe-area, touch copy visibility, iOS anti-zoom, non-:has() fallback, modal fallback, print
        for required_css in (
            '[data-theme="dark"]',
            '[data-theme="light"]',
            "100dvh",
            "safe-area-inset-bottom",
            ".mod-card.checked",
            '.modal[data-open="true"]',
            "@media (hover: none)",
            "@media (max-width: 1024px)",
            "@media (max-width: 768px)",
            "font-size: 16px;",
            "@media print",
            ".inspector-drawer",
            ".cmd-modal",
            ".bottom-nav",
        ):
            self.assertIn(required_css, css, f"Missing CSS compat/enterprise rule: {required_css}")

    def test_app_js_security_csp_icon_integrity_and_syntax_balance(self):
        with open(os.path.join(STATIC_DIR, "app.js"), "r", encoding="utf-8") as fh:
            js = fh.read()

        # 1. Strict XSS safety: innerHTML ONLY for static ICONS markup
        inner_hits = [ln.strip() for ln in js.splitlines() if "innerHTML" in ln and not ln.strip().startswith("*")]
        self.assertEqual(len(inner_hits), 1, f"Unexpected innerHTML usage: {inner_hits}")
        self.assertIn("constant markup only", inner_hits[0])

        # 2. Strict CSP compliance: no inline `style:` attribute passed to el()
        self.assertNotRegex(js, r"\bstyle\s*:\s*['\"]")

        # 3. Every icon referenced via ico: '...' or icon('...') is defined in ICONS
        icons_block = re.search(r"const ICONS = \{(.*?)\n  \};", js, re.S)
        self.assertIsNotNone(icons_block)
        defined_icons = set(re.findall(r"^\s+([a-z0-9_]+)\s*:", icons_block.group(1), re.M))
        used_icons = set(re.findall(r"\bico:\s*'([a-z0-9_]+)'", js))
        used_icons.update(re.findall(r"\bicon\(\s*'([a-z0-9_]+)'\s*\)", js))
        missing_icons = used_icons - defined_icons
        self.assertEqual(missing_icons, set(), f"Undefined ICONS referenced in app.js: {missing_icons}")

        # 4. Core enterprise & compat functions present
        for sym in (
            "function openModal(",
            "function closeModal(",
            "function applyTheme(",
            "function openFindingDrawer(",
            "function openCommandPalette(",
            "function viewOverview(",
            "function viewHub(",
            "['sbom', 'SBOM', 'download']",
        ):
            self.assertIn(sym, js, f"Missing expected symbol in app.js: {sym}")

        # 5. Balanced JS syntax check
        ok, msg = _check_js_delimiters_balanced(js)
        self.assertTrue(ok, f"JS syntax balance error: {msg}")


if __name__ == "__main__":
    unittest.main()
