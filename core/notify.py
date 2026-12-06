"""
Outbound notifications for Web-Sentinel (Telegram & Discord webhooks).
Pure standard library. Never raises into the scan pipeline: failures are logged and swallowed.

Config comes from CLI flags or environment variables:
  --notify telegram|discord|all
  Telegram: WEBSENTINEL_TELEGRAM_TOKEN + WEBSENTINEL_TELEGRAM_CHAT
  Discord:  WEBSENTINEL_DISCORD_WEBHOOK
"""

import os
import json
import urllib.parse
import urllib.request

from core.config import VERSION
from core.ui import print_info, print_warning


def _post_json(url: str, payload: dict, timeout: float = 10.0) -> bool:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json", "User-Agent": f"WebSentinel/{VERSION}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception as exc:
        print_warning(f"Notifikasi gagal dikirim: {type(exc).__name__}: {exc}")
        return False


def _post_form(url: str, fields: dict, timeout: float = 10.0) -> bool:
    data = urllib.parse.urlencode(fields).encode("utf-8")
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": f"WebSentinel/{VERSION}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300
    except Exception as exc:
        print_warning(f"Notifikasi Telegram gagal: {type(exc).__name__}: {exc}")
        return False


class Notifier:
    """Resolves notification channels from flags/env and sends scan summaries."""

    def __init__(self, channels=None, telegram_token=None, telegram_chat=None, discord_webhook=None):
        channels = channels or []
        if "all" in channels:
            channels = ["telegram", "discord"]
        self.channels = set(channels)
        self.telegram_token = telegram_token or os.environ.get("WEBSENTINEL_TELEGRAM_TOKEN")
        self.telegram_chat = telegram_chat or os.environ.get("WEBSENTINEL_TELEGRAM_CHAT")
        self.discord_webhook = discord_webhook or os.environ.get("WEBSENTINEL_DISCORD_WEBHOOK")

    def enabled(self) -> bool:
        return bool(self.channels)

    def _telegram_ready(self) -> bool:
        return bool(self.telegram_token and self.telegram_chat)

    def _discord_ready(self) -> bool:
        return bool(self.discord_webhook)

    def send_scan_summary(self, target: str, counts: dict, top_findings: list, report_links=None):
        """Send a formatted summary to every configured, credentialed channel."""
        if not self.channels:
            return

        total = sum(counts.values())
        header = f"🛡️ Web-Sentinel — {target}"
        sev_line = " | ".join(f"{k} {counts.get(k, 0)}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
        lines = [header, f"Total temuan: {total}", sev_line]
        for f in (top_findings or [])[:5]:
            lines.append(f"• [{f.get('severity')}] {f.get('title')} — {f.get('location')}")
        for link in (report_links or []):
            lines.append(link)
        text = "\n".join(lines)

        if "telegram" in self.channels:
            if self._telegram_ready():
                ok = _post_form(
                    f"https://api.telegram.org/bot{self.telegram_token}/sendMessage",
                    {"chat_id": self.telegram_chat, "text": text, "disable_web_page_preview": "true"},
                )
                if ok:
                    print_info("Notifikasi Telegram terkirim.")
            else:
                print_warning("Telegram dipilih tapi token/chat belum diset "
                              "(WEBSENTINEL_TELEGRAM_TOKEN / WEBSENTINEL_TELEGRAM_CHAT).")

        if "discord" in self.channels:
            if self._discord_ready():
                color = (0xDC2626 if counts.get("CRITICAL") else 0xF59E0B if counts.get("HIGH")
                         else 0x3B82F6 if total else 0x22C55E)
                embed = {
                    "title": header,
                    "description": f"Total temuan: **{total}**\n{sev_line}",
                    "color": color,
                    "fields": [
                        {"name": f"[{f.get('severity')}] {f.get('title')}"[:256],
                         "value": str(f.get("location"))[:1024], "inline": False}
                        for f in (top_findings or [])[:5]
                    ],
                }
                if report_links:
                    embed["fields"].append({"name": "Laporan", "value": "\n".join(report_links)[:1024]})
                ok = _post_json(self.discord_webhook, {"embeds": [embed]})
                if ok:
                    print_info("Notifikasi Discord terkirim.")
            else:
                print_warning("Discord dipilih tapi webhook belum diset (WEBSENTINEL_DISCORD_WEBHOOK).")
