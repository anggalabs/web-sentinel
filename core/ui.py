"""
Terminal UI design system for Web-Sentinel (Pure Python Stdlib).

Provides:
- Responsive terminal width awareness (Termux portrait, 80-col CI, and desktop terminals)
- `NO_COLOR` / `FORCE_COLOR` / `--no-color` / TTY-aware styling (preserves ANSI for Web UI StdoutRouter)
- `--quiet` mode control
- Clean rounded cards (`banner`, `print_kv_panel`, `print_audit_summary`)
- Width-aware, ANSI-safe tables (`print_table`) with semantic severity/status badges
- Consistent status log lines (`print_info`, `print_success`, `print_warning`, `print_danger`)
"""

import os
import re
import shutil
import sys
import textwrap
import threading
import time

from core.config import VERSION

ANSI_REGEX = re.compile(r"\x1b\[[0-9;]*m")

_NO_COLOR_OVERRIDE = None  # None = auto, True = force plain, False = force color
_QUIET_MODE = False
_WIDTH_OVERRIDE = None

_RIGHT_ALIGN_HEADERS = {
    "paths",
    "rules",
    "targets",
    "scans",
    "risk",
    "findings",
    "requests",
    "req/s",
    "score",
    "port",
    "count",
    "status",
    "id",
}


class Colors:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"

    # Foreground
    GRAY = "\033[90m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"

    # Backgrounds
    BG_RED = "\033[41m"
    BG_GREEN = "\033[42m"
    BG_YELLOW = "\033[43m"
    BG_BLUE = "\033[44m"


def enable_unicode_output():
    """Make stdout/stderr tolerate box-drawing & ANSI output on legacy consoles."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is None:
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def configure_ui(no_color=None, quiet=None, width=None):
    """Configure runtime CLI presentation flags (color, quiet mode, fixed width)."""
    global _NO_COLOR_OVERRIDE, _QUIET_MODE, _WIDTH_OVERRIDE
    if no_color is not None:
        _NO_COLOR_OVERRIDE = bool(no_color)
    if quiet is not None:
        _QUIET_MODE = bool(quiet)
    if width is not None:
        _WIDTH_OVERRIDE = int(width) if int(width) > 0 else None


def reset_ui_config():
    """Reset runtime UI overrides back to auto-detected defaults."""
    global _NO_COLOR_OVERRIDE, _QUIET_MODE, _WIDTH_OVERRIDE
    _NO_COLOR_OVERRIDE = None
    _QUIET_MODE = False
    _WIDTH_OVERRIDE = None


def is_quiet() -> bool:
    return bool(_QUIET_MODE)


def _is_webui_router() -> bool:
    return hasattr(sys.stdout, "original") and hasattr(sys.stdout, "sink")


def use_color() -> bool:
    """Return True when ANSI colors should be emitted."""
    if _NO_COLOR_OVERRIDE is True:
        return False
    if _NO_COLOR_OVERRIDE is False:
        return True
    if os.environ.get("NO_COLOR", "") != "":
        return False
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    if os.environ.get("FORCE_COLOR", "") not in ("", "0"):
        return True
    if os.environ.get("CLICOLOR_FORCE", "") not in ("", "0"):
        return True
    if _is_webui_router():
        return True
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def strip_ansi(text) -> str:
    return ANSI_REGEX.sub("", str(text))


def visible_len(text) -> int:
    return len(strip_ansi(text))


def style(text, *codes) -> str:
    s = str(text)
    if not codes or not use_color():
        return s
    return "".join(codes) + s + Colors.RESET


def _emit(line: str):
    if not use_color():
        line = strip_ansi(line)
    print(line)


def get_terminal_width(min_width: int = 50, max_width: int = 110) -> int:
    """Detect effective terminal width with sensible bounds for Termux, CI, and desktops."""
    if _WIDTH_OVERRIDE is not None:
        return max(44, min(_WIDTH_OVERRIDE, 140))

    cols_env = os.environ.get("COLUMNS", "").strip()
    if cols_env.isdigit() and int(cols_env) >= 40:
        return max(min_width, min(int(cols_env), max_width))

    if _is_webui_router():
        return 96

    try:
        cols = shutil.get_terminal_size(fallback=(100, 24)).columns
    except Exception:
        cols = 100
    if cols <= 0:
        cols = 100
    return max(min_width, min(cols, max_width))


def truncate_visible(text, max_width: int) -> str:
    """ANSI-safe single-line truncation with ellipsis (preserves leading indentation)."""
    raw = " ".join(str(text).replace("\t", " ").splitlines()).rstrip()
    if max_width <= 0:
        return ""
    if visible_len(raw) <= max_width:
        return raw
    if max_width == 1:
        return "…"

    target = max_width - 1
    out = []
    vis = 0
    has_ansi = False
    i = 0
    n = len(raw)
    while i < n and vis < target:
        m = ANSI_REGEX.match(raw, i)
        if m:
            out.append(m.group(0))
            has_ansi = True
            i = m.end()
            continue
        out.append(raw[i])
        vis += 1
        i += 1
    out.append("…")
    if has_ansi:
        out.append(Colors.RESET)
    return "".join(out)


def severity_badge(label: str) -> str:
    """Colorize standard security severity / status tokens while keeping plain text intact."""
    raw = str(label)
    if "\x1b[" in raw or not use_color():
        return raw
    key = raw.strip().upper()
    if key == "CRITICAL":
        return f"{Colors.RED}{Colors.BOLD}{raw}{Colors.RESET}"
    if key in ("HIGH", "VULNERABLE", "FAIL", "EXPIRED", "DANGEROUS"):
        return f"{Colors.RED}{raw}{Colors.RESET}"
    if key in ("MEDIUM", "WEAK", "MISSING", "RESTRICTED", "WARN", "WARNING"):
        return f"{Colors.YELLOW}{raw}{Colors.RESET}"
    if key in ("LOW",):
        return f"{Colors.CYAN}{raw}{Colors.RESET}"
    if key in ("INFO", "NONE", "SKIPPED", "UNCHANGED"):
        return f"{Colors.GRAY}{raw}{Colors.RESET}"
    if key in ("PASS", "SECURE", "OK", "CONFIGURED", "OPEN", "ACTIVE") or key.startswith("STRICT"):
        return f"{Colors.GREEN}{raw}{Colors.RESET}"
    return raw


def _format_cell_auto(header: str, value: str) -> str:
    raw = " ".join(str(value).replace("\t", " ").splitlines()).strip()
    if "\x1b[" in raw or not use_color():
        return raw
    h_low = str(header).strip().lower()
    if h_low == "status" and raw.isdigit():
        code = int(raw)
        if 200 <= code < 300:
            return f"{Colors.GREEN}{raw}{Colors.RESET}"
        if 300 <= code < 400:
            return f"{Colors.CYAN}{raw}{Colors.RESET}"
        if code in (401, 403):
            return f"{Colors.YELLOW}{raw}{Colors.RESET}"
        if code >= 500:
            return f"{Colors.RED}{raw}{Colors.RESET}"
        return raw
    return severity_badge(raw)


def _pad_cell(text: str, width: int, align: str = "left") -> str:
    clipped = truncate_visible(text, width)
    pad = max(0, width - visible_len(clipped))
    if align == "right":
        return (" " * pad) + clipped
    return clipped + (" " * pad)


def _box_line(content: str, inner_width: int, border_color: str = Colors.CYAN) -> str:
    clipped = truncate_visible(content, inner_width)
    pad = max(0, inner_width - visible_len(clipped))
    bar = style("│", border_color)
    return f"{bar} {clipped}{' ' * pad} {bar}"


def banner(version: str = None, capabilities: str = None):
    """Render a crisp, terminal-width-adaptive header banner (suppressed in --quiet)."""
    if is_quiet():
        return
    ver = version or VERSION
    width = get_terminal_width()
    box_w = min(width, 92)
    inner = max(36, box_w - 4)

    top = style("╭" + "─" * (box_w - 2) + "╮", Colors.CYAN)
    bot = style("╰" + "─" * (box_w - 2) + "╯", Colors.CYAN)

    title_line = (
        f"{style('WEB-SENTINEL', Colors.CYAN, Colors.BOLD)}  "
        f"{style(f'v{ver}', Colors.WHITE, Colors.BOLD)}"
    )
    if inner >= 68:
        tagline = style("Modular Web/API Security Audit & Recon Platform", Colors.DIM)
        line1 = f"{title_line}  {style('·', Colors.GRAY)}  {tagline}"
        lines = [line1]
        meta = capabilities or "Zero-Dependency Python Stdlib Core"
        lines.append(style(f"Runtime  {meta}", Colors.GRAY))
    else:
        lines = [
            title_line,
            style("Web/API Security Audit & Recon Platform", Colors.DIM),
        ]
        if capabilities:
            lines.append(style(capabilities, Colors.GRAY))

    _emit("")
    _emit(top)
    for ln in lines:
        _emit(_box_line(ln, inner, Colors.CYAN))
    _emit(bot)


def print_info(msg):
    if is_quiet():
        return
    _emit(f"  {style('[*]', Colors.BLUE)} {msg}")


def print_success(msg):
    _emit(f"  {style('[+]', Colors.GREEN, Colors.BOLD)} {msg}")


def print_warning(msg):
    _emit(f"  {style('[!]', Colors.YELLOW, Colors.BOLD)} {msg}")


def print_danger(msg):
    _emit(f"  {style('[-]', Colors.RED, Colors.BOLD)} {style(msg, Colors.BOLD)}")


def print_header(title: str, step: int = None, total: int = None):
    """Render a clean single-line section divider with optional [step/total] progress."""
    if is_quiet():
        return
    width = get_terminal_width()
    prefix = "── "
    step_str = f"[{step}/{total}] " if (step is not None and total is not None and total > 0) else ""
    label = f"{step_str}{title}"
    max_label = max(20, width - len(prefix) - 6)
    clipped = truncate_visible(label, max_label)
    fill_len = max(3, width - len(prefix) - visible_len(clipped) - 1)

    rendered = (
        f"\n{style(prefix, Colors.CYAN)}"
        f"{style(step_str, Colors.CYAN, Colors.BOLD) if step_str else ''}"
        f"{style(truncate_visible(title, max(12, max_label - len(step_str))), Colors.WHITE, Colors.BOLD)} "
        f"{style('─' * fill_len, Colors.GRAY)}"
    )
    _emit(rendered)


def print_kv_panel(title: str, items: list, accent: str = Colors.CYAN):
    """Render a clean rounded key-value panel that adapts safely to narrow terminals."""
    if is_quiet() or not items:
        return
    width = get_terminal_width()
    box_w = min(width, 92)
    inner = max(36, box_w - 4)

    clean_title = truncate_visible(title, max(16, box_w - 8))
    top_fill = max(2, box_w - 5 - visible_len(clean_title))
    top = (
        f"{style('╭─ ', accent)}{style(clean_title, Colors.WHITE, Colors.BOLD)} "
        f"{style('─' * top_fill + '╮', accent)}"
    )
    bot = style("╰" + "─" * (box_w - 2) + "╯", accent)

    key_w = min(18, max((visible_len(k) for k, _ in items), default=10))
    val_w = max(14, inner - key_w - 2)

    _emit("")
    _emit(top)
    for k, v in items:
        key_txt = style(f"{str(k):<{key_w}}", Colors.GRAY)
        val_raw = str(v)
        # Wrap plain multi-segment values gracefully if very long; keep ANSI lines single-line
        if "\x1b[" not in val_raw and len(val_raw) > val_w and " " in val_raw:
            wrapped = textwrap.wrap(val_raw, width=val_w, break_long_words=True, break_on_hyphens=False) or [val_raw]
            for idx, part in enumerate(wrapped[:3]):
                lead = key_txt if idx == 0 else (" " * key_w)
                if idx == 2 and len(wrapped) > 3:
                    part = truncate_visible(part + " …", val_w)
                _emit(_box_line(f"{lead}  {part}", inner, accent))
        else:
            _emit(_box_line(f"{key_txt}  {truncate_visible(val_raw, val_w)}", inner, accent))
    _emit(bot)


def print_audit_summary(
    domain: str,
    counts: dict,
    risk_score: int,
    duration_s: float,
    telemetry: dict,
    saved_files: list = None,
    profile: str = "appsec",
    workspace: str = "default",
    transport: str = "stdlib-h1",
    coverage: dict = None,
):
    """Render an industry-standard Executive Audit Summary card after scan completion."""
    c_crit = int(counts.get("CRITICAL", 0))
    c_high = int(counts.get("HIGH", 0))
    c_med = int(counts.get("MEDIUM", 0))
    c_low = int(counts.get("LOW", 0))
    c_info = int(counts.get("INFO", 0))
    total_f = c_crit + c_high + c_med + c_low + c_info
    reqs = int(telemetry.get("requests", 0))
    avg_ms = telemetry.get("avg_latency_ms", 0)
    errs = int(telemetry.get("errors", 0))
    thr = int(telemetry.get("throttled", 0))
    cov = coverage or {}
    cov_status = str(cov.get("status") or "").upper()
    cov_score = cov.get("coverage_score")

    if is_quiet():
        files_s = ", ".join(saved_files or [])
        cov_tag = f" | coverage={cov_status}({cov_score}%)" if cov_status else ""
        print_success(
            f"{domain} | risk={risk_score}/100 | total={total_f} "
            f"(C:{c_crit} H:{c_high} M:{c_med} L:{c_low} I:{c_info}){cov_tag} | "
            f"{reqs} req ({avg_ms}ms avg) | reports: {files_s or '-'}"
        )
        return

    if risk_score >= 70 or c_crit > 0:
        risk_color = Colors.RED
        risk_tier = "CRITICAL" if c_crit > 0 or risk_score >= 80 else "HIGH"
    elif risk_score >= 40 or c_high > 0:
        risk_color = Colors.YELLOW
        risk_tier = "ELEVATED"
    elif total_f > 0:
        risk_color = Colors.CYAN
        risk_tier = "MODERATE"
    else:
        risk_color = Colors.GREEN
        risk_tier = "LOW"

    sev_strip = "  ".join(
        [
            style(f"CRIT {c_crit}", Colors.RED, Colors.BOLD) if c_crit else style("CRIT 0", Colors.GRAY),
            style(f"HIGH {c_high}", Colors.RED) if c_high else style("HIGH 0", Colors.GRAY),
            style(f"MED {c_med}", Colors.YELLOW) if c_med else style("MED 0", Colors.GRAY),
            style(f"LOW {c_low}", Colors.CYAN) if c_low else style("LOW 0", Colors.GRAY),
            style(f"INFO {c_info}", Colors.GRAY),
        ]
    )

    items = [
        ("Risk Score", f"{style(f'{risk_score}/100', risk_color, Colors.BOLD)} {style(f'({risk_tier})', risk_color)}"),
        ("Findings", f"{sev_strip}  {style(f'(total {total_f})', Colors.GRAY)}"),
        ("Scope / Mode", f"profile={profile} · workspace={workspace} · transport={transport}"),
        ("Telemetry", f"{reqs} req · {avg_ms} ms avg · {duration_s:.1f}s · {errs} err · {thr} 429"),
    ]
    if cov_status:
        if cov_status == "BLOCKED":
            c_col = Colors.RED
        elif cov_status == "DEGRADED":
            c_col = Colors.YELLOW
        else:
            c_col = Colors.GREEN
        blk = int(cov.get("blocked_requests", 0))
        cov_meta = f" · {blk} WAF block(s)" if blk else ""
        items.append((
            "Coverage",
            f"{style(cov_status, c_col, Colors.BOLD)} {style(f'({cov_score}/100)', c_col)}{cov_meta}",
        ))
        if cov_status in ("DEGRADED", "BLOCKED"):
            for warn_msg in (cov.get("warnings") or [])[:2]:
                items.append(("Warning", style(warn_msg, c_col)))

    if saved_files:
        for idx, path in enumerate(saved_files):
            ext = os.path.splitext(path)[1].lstrip(".").upper() or "FILE"
            tag = style(f"[{ext}]".ljust(7), Colors.CYAN)
            items.append(("Reports" if idx == 0 else "", f"{tag} {path}"))

    print_kv_panel(f"Audit Summary · {domain}", items, accent=risk_color)


def _compute_column_widths(headers: list, rows: list, avail: int) -> list:
    ncols = len(headers)
    natural = [visible_len(h) for h in headers]
    for row in rows:
        for i in range(ncols):
            natural[i] = max(natural[i], visible_len(row[i]))

    sep_total = 3 * max(0, ncols - 1)
    budget = max(ncols * 6, avail - sep_total)
    if sum(natural) <= budget:
        return natural

    # Minimum floor widths: protect short identifier/badge columns, shrink wide text columns first
    floors = []
    for i, h in enumerate(headers):
        h_low = str(h).strip().lower()
        if h_low in ("severity", "status", "method", "verdict", "port", "id", "risk", "score", "paths", "rules"):
            floors.append(min(natural[i], max(visible_len(h), 8)))
        else:
            floors.append(min(natural[i], max(visible_len(h), 10)))

    widths = list(natural)
    while sum(widths) > budget:
        # Pick the widest column that is still above its floor
        candidates = [i for i in range(ncols) if widths[i] > floors[i]]
        if not candidates:
            # Last resort on ultra-narrow screens: shrink widest column above 6
            candidates = [i for i in range(ncols) if widths[i] > 6]
            if not candidates:
                break
        widest = max(candidates, key=lambda idx: widths[idx])
        widths[widest] -= 1
    return widths


def print_table(headers, rows, title: str = None, max_width: int = None, right_align=None):
    """Render a clean, terminal-width-aware ANSI table that never wraps uncontrollably."""
    if not rows:
        print_info("No data available to display.")
        return

    ncols = len(headers)
    norm_rows = []
    for row in rows:
        r = list(row)[:ncols]
        if len(r) < ncols:
            r.extend([""] * (ncols - len(r)))
        norm_rows.append([_format_cell_auto(headers[i], r[i]) for i in range(ncols)])

    avail = (max_width or get_terminal_width()) - 2
    col_widths = _compute_column_widths(headers, norm_rows, avail)

    align_set = set(right_align or ())
    num_re = re.compile(r"^[0-9.,/%+-]+$")
    col_aligns = []
    for i, h in enumerate(headers):
        h_low = str(h).strip().lower()
        if i in align_set or h_low in align_set:
            col_aligns.append("right")
            continue
        if h_low in _RIGHT_ALIGN_HEADERS:
            if all(num_re.match(strip_ansi(r[i]).strip()) for r in norm_rows if strip_ansi(r[i]).strip()):
                col_aligns.append("right")
                continue
        col_aligns.append("left")

    if title:
        _emit(f"\n  {style(title, Colors.WHITE, Colors.BOLD)}")
    else:
        _emit("")

    sep_bar = style(" │ ", Colors.GRAY)
    header_cells = [
        style(_pad_cell(str(h), col_widths[i], col_aligns[i]), Colors.WHITE, Colors.BOLD)
        for i, h in enumerate(headers)
    ]
    divider = style("─┼─".join("─" * w for w in col_widths), Colors.GRAY)

    _emit("  " + sep_bar.join(header_cells))
    _emit("  " + divider)
    for row in norm_rows:
        cells = [_pad_cell(row[i], col_widths[i], col_aligns[i]) for i in range(ncols)]
        _emit("  " + sep_bar.join(cells))


class LiveProgress:
    """Thread-safe pure-stdlib TTY progress bar (silent no-op in non-TTY, CI, Web UI & --quiet)."""

    def __init__(self, label: str, total: int, unit: str = "req", min_interval: float = 0.08):
        self.label = str(label or "Working")
        self.total = max(0, int(total or 0))
        self.unit = str(unit or "item")
        self.min_interval = max(0.02, float(min_interval))
        self.completed = 0
        self._lock = threading.Lock()
        self._started = time.monotonic()
        self._last_draw = 0.0
        self._active = self._should_enable()
        self._drawn = False

    def _should_enable(self) -> bool:
        if self.total <= 0 or is_quiet() or _is_webui_router():
            return False
        try:
            return bool(sys.stdout.isatty())
        except Exception:
            return False

    def format_line(self) -> str:
        elapsed = max(0.001, time.monotonic() - self._started)
        pct = min(100, int((self.completed / max(1, self.total)) * 100))
        rate = self.completed / elapsed
        width = get_terminal_width()
        bar_w = 18 if width >= 72 else 10
        filled = int((pct / 100.0) * bar_w)
        bar = "=" * filled + (">" if filled < bar_w and pct > 0 else "")
        bar = bar.ljust(bar_w)
        line = f"  [{bar}] {self.completed}/{self.total} ({pct:3d}%) · {rate:.1f} {self.unit}/s · {self.label}"
        return truncate_visible(line, max(24, width - 1))

    def update(self, step: int = 1):
        with self._lock:
            self.completed = min(self.total, self.completed + int(step or 0))
            if not self._active:
                return
            now = time.monotonic()
            if self.completed < self.total and (now - self._last_draw) < self.min_interval:
                return
            self._last_draw = now
            self._drawn = True
            try:
                sys.stdout.write("\r\x1b[2K" + self.format_line())
                sys.stdout.flush()
            except Exception:
                self._active = False

    def finish(self):
        with self._lock:
            if self._drawn:
                try:
                    sys.stdout.write("\r\x1b[2K")
                    sys.stdout.flush()
                except Exception:
                    pass
                self._drawn = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.finish()
        return False
