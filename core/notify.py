"""
Outbound notifications for Web-Sentinel (Telegram, Discord, Slack & Generic JSON Webhook).
Pure standard library, routed through PersistentSession so --proxy & timeouts apply cleanly.
Never raises into the scan pipeline: failures are logged and swallowed.

Config comes from CLI flags or environment variables:
  --notify telegram|discord|slack|webhook|all
  Telegram: WEBSENTINEL_TELEGRAM_TOKEN + WEBSENTINEL_TELEGRAM_CHAT
  Discord:  WEBSENTINEL_DISCORD_WEBHOOK
  Slack:    WEBSENTINEL_SLACK_WEBHOOK
  Webhook:  WEBSENTINEL_WEBHOOK_URL
"""

import os
import json
import urllib.parse

from core.config import VERSION
from core.http_client import PersistentSession
from core.ui import print_info, print_warning


def _post_json(url: str, payload: dict, timeout: float = 10.0, proxy: str = None) -> bool:
    data = json.dumps(payload).encode("utf-8")
    try:
        with PersistentSession(timeout=timeout, proxy_url=proxy, user_agent=f"WebSentinel/{VERSION}",
                               max_retries=1, use_cookie_jar=False) as sess:
            resp = sess.request(
                "POST",
                url,
                headers={"Content-Type": "application/json"},
                body=data,
                follow_redirects=False,
            )
            return 200 <= resp["status"] < 300
    except Exception as exc:
        print_warning(f"Notifikasi gagal dikirim: {type(exc).__name__}: {exc}")
        return False


def _post_form(url: str, fields: dict, timeout: float = 10.0, proxy: str = None) -> bool:
    data = urllib.parse.urlencode(fields).encode("utf-8")
    try:
        with PersistentSession(timeout=timeout, proxy_url=proxy, user_agent=f"WebSentinel/{VERSION}",
                               max_retries=1, use_cookie_jar=False) as sess:
            resp = sess.request(
                "POST",
                url,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body=data,
                follow_redirects=False,
            )
            return 200 <= resp["status"] < 300
    except Exception as exc:
        print_warning(f"Notifikasi Telegram gagal: {type(exc).__name__}: {exc}")
        return False


class Notifier:
    """Resolves notification channels from flags/env and sends scan summaries or diff alerts."""

    def __init__(
        self,
        channels=None,
        telegram_token=None,
        telegram_chat=None,
        discord_webhook=None,
        slack_webhook=None,
        generic_webhook=None,
        proxy: str = None,
    ):
        channels = channels or []
        if "all" in channels:
            channels = ["telegram", "discord", "slack", "webhook"]
        self.channels = set(channels)
        self.proxy = proxy
        self.telegram_token = telegram_token or os.environ.get("WEBSENTINEL_TELEGRAM_TOKEN")
        self.telegram_chat = telegram_chat or os.environ.get("WEBSENTINEL_TELEGRAM_CHAT")
        self.discord_webhook = discord_webhook or os.environ.get("WEBSENTINEL_DISCORD_WEBHOOK")
        self.slack_webhook = slack_webhook or os.environ.get("WEBSENTINEL_SLACK_WEBHOOK")
        self.generic_webhook = generic_webhook or os.environ.get("WEBSENTINEL_WEBHOOK_URL")

    def enabled(self) -> bool:
        return bool(self.channels)

    def _telegram_ready(self) -> bool:
        return bool(self.telegram_token and self.telegram_chat)

    def _discord_ready(self) -> bool:
        return bool(self.discord_webhook)

    def _slack_ready(self) -> bool:
        return bool(self.slack_webhook)

    def _webhook_ready(self) -> bool:
        return bool(self.generic_webhook)

    def _dispatch_message(self, header: str, summary_text: str, counts: dict, items: list,
                          report_links=None, extra_payload: dict = None) -> dict:
        sent = {}
        total = sum(counts.values())
        sev_line = " | ".join(f"{k} {counts.get(k, 0)}" for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
        lines = [header, summary_text, sev_line]
        for f in (items or [])[:6]:
            lines.append(f"• [{f.get('severity')}] {f.get('title')} — {f.get('location')}")
        for link in (report_links or []):
            lines.append(link)
        text = "\n".join(lines)

        if "telegram" in self.channels:
            if self._telegram_ready():
                ok = _post_form(
                    f"https://api.telegram.org/bot{self.telegram_token}/sendMessage",
                    {"chat_id": self.telegram_chat, "text": text, "disable_web_page_preview": "true"},
                    proxy=self.proxy,
                )
                sent["telegram"] = ok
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
                    "description": f"{summary_text}\n{sev_line}",
                    "color": color,
                    "fields": [
                        {"name": f"[{f.get('severity')}] {f.get('title')}"[:256],
                         "value": str(f.get("location"))[:1024], "inline": False}
                        for f in (items or [])[:6]
                    ],
                }
                if report_links:
                    embed["fields"].append({"name": "Laporan", "value": "\n".join(report_links)[:1024]})
                ok = _post_json(self.discord_webhook, {"embeds": [embed]}, proxy=self.proxy)
                sent["discord"] = ok
                if ok:
                    print_info("Notifikasi Discord terkirim.")
            else:
                print_warning("Discord dipilih tapi webhook belum diset (WEBSENTINEL_DISCORD_WEBHOOK).")

        if "slack" in self.channels:
            if self._slack_ready():
                ok = _post_json(self.slack_webhook, {"text": text}, proxy=self.proxy)
                sent["slack"] = ok
                if ok:
                    print_info("Notifikasi Slack terkirim.")
            else:
                print_warning("Slack dipilih tapi webhook belum diset (WEBSENTINEL_SLACK_WEBHOOK).")

        if "webhook" in self.channels:
            if self._webhook_ready():
                body = {
                    "tool": "Web-Sentinel",
                    "version": VERSION,
                    "header": header,
                    "summary": summary_text,
                    "counts": counts,
                    "findings": (items or [])[:25],
                    "report_links": list(report_links or []),
                }
                if extra_payload:
                    body.update(extra_payload)
                ok = _post_json(self.generic_webhook, body, proxy=self.proxy)
                sent["webhook"] = ok
                if ok:
                    print_info("Notifikasi Webhook terkirim.")
            else:
                print_warning("Webhook dipilih tapi URL belum diset (WEBSENTINEL_WEBHOOK_URL).")

        return sent

    def send_scan_summary(self, target: str, counts: dict, top_findings: list, report_links=None) -> dict:
        """Send a formatted summary to every configured, credentialed channel."""
        if not self.channels:
            return {}
        total = sum(counts.values())
        return self._dispatch_message(
            header=f"🛡️ Web-Sentinel — {target}",
            summary_text=f"Total temuan: {total}",
            counts=counts,
            items=top_findings,
            report_links=report_links,
            extra_payload={"event": "scan_summary", "target": target},
        )

    def send_diff_alert(self, target: str, diff_result: dict, report_links=None) -> dict:
        """Send a targeted alert ONLY if there are new or regressed findings."""
        if not self.channels or not diff_result:
            return {}
        new_items = diff_result.get("new", [])
        reg_items = diff_result.get("regressed", [])
        alert_items = list(new_items) + list(reg_items)
        if not alert_items:
            return {}

        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in alert_items:
            sev = str(f.get("severity", "INFO")).upper()
            counts[sev] = counts.get(sev, 0) + 1

        summary = (
            f"Perubahan keamanan terdeteksi: {len(new_items)} temuan baru, "
            f"{len(reg_items)} regresi, {len(diff_result.get('fixed', []))} diperbaiki."
        )
        return self._dispatch_message(
            header=f"🚨 Web-Sentinel Monitor Alert — {target}",
            summary_text=summary,
            counts=counts,
            items=alert_items,
            report_links=report_links,
            extra_payload={"event": "monitor_diff_alert", "target": target, "diff_summary": diff_result.get("summary")},
        )

    def send_workspace_digest(
        self,
        ws_summary: dict,
        ws_trends: dict = None,
        report_links: list = None,
    ) -> dict:
        """Send a consolidated multi-target executive digest for a workspace."""
        if not self.channels or not ws_summary:
            return {}
        ws_name = ws_summary.get("name", "default")
        counts = ws_summary.get("counts") or {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        risk_score = int(ws_summary.get("risk_score", 0))
        target_count = int(ws_summary.get("target_count", 0))
        total_findings = int(ws_summary.get("total_findings", 0))

        parts = [f"Targets: {target_count} | Workspace Risk: {risk_score}/100 | Open Findings: {total_findings}"]
        rem = (ws_trends or {}).get("remediation_summary") or {}
        if rem:
            sign = "+" if int(rem.get("net_risk_delta", 0)) > 0 else ""
            parts.append(
                f"Delta: +{rem.get('total_new', 0)} new, {rem.get('total_regressed', 0)} regressed, "
                f"-{rem.get('total_fixed', 0)} fixed (net risk {sign}{rem.get('net_risk_delta', 0)})"
            )
        top_targets = (ws_summary.get("targets") or [])[:4]
        if top_targets:
            t_str = ", ".join(f"{t['domain']} ({t['risk_score']}/100)" for t in top_targets)
            parts.append(f"Top Risk Targets: {t_str}")

        return self._dispatch_message(
            header=f"📊 Web-Sentinel Workspace Digest — {ws_name}",
            summary_text="\n".join(parts),
            counts=counts,
            items=(ws_summary.get("findings") or [])[:6],
            report_links=report_links,
            extra_payload={
                "event": "workspace_digest",
                "workspace": ws_name,
                "risk_score": risk_score,
                "target_count": target_count,
                "targets": top_targets,
                "remediation_summary": rem,
            },
        )
