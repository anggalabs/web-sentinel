"""
Fingerprint-Deduped Issue Tracker Exporter for Web-Sentinel (Pure Python Stdlib).

Exports confirmed security findings to:
- GitHub Issues (`provider="github"`)
- GitLab Issues (`provider="gitlab"`)
- Jira REST API (`provider="jira"`)

Every exported issue embeds a stable fingerprint marker (`<!-- ws-fp:<fp> -->` or Jira label
`ws-fp-<fp[:12]>`) and queries existing open tracker items first so re-running scans NEVER
opens duplicate tickets.
"""

import base64
import json
import os
import re
from urllib.parse import quote

from core.config import VERSION
from core.config_profile import finding_fingerprint
from core.http_client import PersistentSession
from core.ui import print_info, print_warning

VALID_PROVIDERS = ("github", "gitlab", "jira")
_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_FP_MARKER_RE = re.compile(r"<!--\s*ws-fp:([a-f0-9]{8,64})\s*-->", re.I)


def build_issue_title(finding: dict, target: str) -> str:
    sev = str(finding.get("severity", "INFO")).upper()
    title = str(finding.get("title") or "Security Finding").strip()
    return f"[Web-Sentinel][{sev}] {title} — {target}"[:220]


def build_issue_body(finding: dict, target: str, org_name: str = "") -> str:
    fp = finding.get("fingerprint") or finding_fingerprint(finding)
    sev = str(finding.get("severity", "INFO")).upper()
    refs = " | ".join(
        x for x in (
            finding.get("owasp"),
            finding.get("owasp_api"),
            f"ASVS {finding['asvs']}" if finding.get("asvs") else "",
            finding.get("cwe"),
            f"CVSS {finding['cvss_score']}" if finding.get("cvss_score") else "",
        )
        if x
    ) or "-"
    lines = [
        f"## Security Finding — `{target}`",
        "",
        f"- **Severity:** `{sev}` ({finding.get('confidence', 'likely')})",
        f"- **Module:** `{finding.get('module', '-')}`",
        f"- **Location:** `{finding.get('location', '-')}`",
        f"- **Standards / CVSS:** {refs}",
    ]
    if org_name:
        lines.append(f"- **Organization / Client:** {org_name}")
    if finding.get("corroborated_by"):
        lines.append(f"- **Corroborated By:** {', '.join(finding['corroborated_by'])}")
    lines.extend([
        "",
        "### Detail",
        str(finding.get("detail") or "-"),
        "",
    ])
    if finding.get("poc_curl"):
        lines.extend([
            "### Proof-of-Concept (`curl`)",
            "```bash",
            str(finding["poc_curl"]),
            "```",
            "",
        ])
    if finding.get("remediation"):
        lines.extend([
            "### Remediation",
            str(finding["remediation"]),
            "",
        ])
    lines.extend([
        "---",
        f"_Generated automatically by Web-Sentinel v{VERSION} (fingerprint `{fp}`)._",
        f"<!-- ws-fp:{fp} -->",
    ])
    return "\n".join(lines)


def _filter_exportable(findings: list, min_severity: str = "HIGH", max_issues: int = 15) -> list:
    threshold = _SEV_RANK.get(str(min_severity or "HIGH").upper(), 1)
    eligible = []
    seen = set()
    for f in findings or []:
        if f.get("suppressed"):
            continue
        sev = str(f.get("severity", "INFO")).upper()
        if _SEV_RANK.get(sev, 9) > threshold:
            continue
        fp = f.get("fingerprint") or finding_fingerprint(f)
        if fp in seen:
            continue
        seen.add(fp)
        item = dict(f)
        item["fingerprint"] = fp
        eligible.append(item)
    eligible.sort(key=lambda x: _SEV_RANK.get(str(x.get("severity", "INFO")).upper(), 5))
    return eligible[: max(1, min(int(max_issues or 15), 50))]


def _extract_existing_fps_from_texts(texts: list) -> set:
    found = set()
    for text in texts or []:
        for m in _FP_MARKER_RE.finditer(str(text or "")):
            found.add(m.group(1).lower())
    return found


class IssueExporter:
    """Exports deduplicated security findings to GitHub, GitLab, or Jira via pure stdlib HTTP."""

    def __init__(
        self,
        provider: str,
        token: str = None,
        repo: str = None,
        project: str = None,
        api_base: str = None,
        jira_email: str = None,
        proxy: str = None,
        timeout: float = 15.0,
    ):
        prov = str(provider or "").strip().lower()
        if prov not in VALID_PROVIDERS:
            raise ValueError(f"Provider issue tracker tidak dikenal: '{provider}'. Pilihan: {', '.join(VALID_PROVIDERS)}")
        self.provider = prov
        self.proxy = proxy
        self.timeout = float(timeout or 15.0)

        if prov == "github":
            self.token = token or os.environ.get("WEBSENTINEL_GITHUB_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
            self.repo = repo or os.environ.get("WEBSENTINEL_GITHUB_REPO") or os.environ.get("GITHUB_REPOSITORY") or ""
            self.api_base = (api_base or os.environ.get("WEBSENTINEL_GITHUB_API") or "https://api.github.com").rstrip("/")
        elif prov == "gitlab":
            self.token = token or os.environ.get("WEBSENTINEL_GITLAB_TOKEN") or ""
            self.project = project or os.environ.get("WEBSENTINEL_GITLAB_PROJECT") or ""
            self.api_base = (api_base or os.environ.get("WEBSENTINEL_GITLAB_URL") or "https://gitlab.com").rstrip("/")
        elif prov == "jira":
            self.token = token or os.environ.get("WEBSENTINEL_JIRA_TOKEN") or ""
            self.jira_email = jira_email or os.environ.get("WEBSENTINEL_JIRA_EMAIL") or ""
            self.project = project or os.environ.get("WEBSENTINEL_JIRA_PROJECT") or ""
            self.api_base = (api_base or os.environ.get("WEBSENTINEL_JIRA_URL") or "").rstrip("/")

    def _validate_config(self):
        if self.provider == "github":
            if not self.token or not self.repo or "/" not in self.repo:
                raise ValueError(
                    "GitHub exporter memerlukan WEBSENTINEL_GITHUB_TOKEN (atau GITHUB_TOKEN) dan WEBSENTINEL_GITHUB_REPO='owner/repo'."
                )
        elif self.provider == "gitlab":
            if not self.token or not self.project:
                raise ValueError(
                    "GitLab exporter memerlukan WEBSENTINEL_GITLAB_TOKEN dan WEBSENTINEL_GITLAB_PROJECT."
                )
        elif self.provider == "jira":
            if not self.api_base or not self.token or not self.project:
                raise ValueError(
                    "Jira exporter memerlukan WEBSENTINEL_JIRA_URL, WEBSENTINEL_JIRA_TOKEN, dan WEBSENTINEL_JIRA_PROJECT."
                )

    def _auth_headers(self) -> dict:
        if self.provider == "github":
            return {
                "Authorization": f"Bearer {self.token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
            }
        if self.provider == "gitlab":
            return {
                "PRIVATE-TOKEN": self.token,
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        # Jira: Basic (email:token) if email set, else Bearer PAT
        if self.jira_email:
            raw = base64.b64encode(f"{self.jira_email}:{self.token}".encode("utf-8")).decode("ascii")
            auth = f"Basic {raw}"
        else:
            auth = f"Bearer {self.token}"
        return {
            "Authorization": auth,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def _fetch_existing_fingerprints(self, sess: PersistentSession) -> set:
        hdrs = self._auth_headers()
        try:
            if self.provider == "github":
                url = f"{self.api_base}/repos/{self.repo}/issues?state=open&labels=web-sentinel&per_page=100"
                resp = sess.request("GET", url, headers=hdrs, follow_redirects=False)
                if resp["status"] == 200:
                    items = json.loads(resp["body"] or "[]")
                    return _extract_existing_fps_from_texts([i.get("body", "") for i in items if isinstance(i, dict)])
            elif self.provider == "gitlab":
                proj = quote(str(self.project), safe="")
                url = f"{self.api_base}/api/v4/projects/{proj}/issues?state=opened&labels=web-sentinel&per_page=100"
                resp = sess.request("GET", url, headers=hdrs, follow_redirects=False)
                if resp["status"] == 200:
                    items = json.loads(resp["body"] or "[]")
                    return _extract_existing_fps_from_texts([i.get("description", "") for i in items if isinstance(i, dict)])
            elif self.provider == "jira":
                jql = quote(f'project = "{self.project}" AND labels = "web-sentinel" AND statusCategory != Done', safe="")
                url = f"{self.api_base}/rest/api/2/search?jql={jql}&fields=labels,description&maxResults=100"
                resp = sess.request("GET", url, headers=hdrs, follow_redirects=False)
                if resp["status"] == 200:
                    data = json.loads(resp["body"] or "{}")
                    fps = set()
                    for iss in data.get("issues") or []:
                        fields = iss.get("fields") or {}
                        fps |= _extract_existing_fps_from_texts([fields.get("description", "")])
                        for lbl in fields.get("labels") or []:
                            if str(lbl).startswith("ws-fp-"):
                                fps.add(str(lbl)[6:].lower())
                    return fps
        except Exception as exc:
            print_warning(f"Gagal memeriksa existing issues untuk deduplikasi: {type(exc).__name__}: {exc}")
        return set()

    def _build_create_request(self, finding: dict, target: str, org_name: str = "") -> tuple:
        fp = finding["fingerprint"]
        sev = str(finding.get("severity", "HIGH")).lower()
        title = build_issue_title(finding, target)
        body = build_issue_body(finding, target, org_name=org_name)

        if self.provider == "github":
            url = f"{self.api_base}/repos/{self.repo}/issues"
            payload = {"title": title, "body": body, "labels": ["security", "web-sentinel", f"severity:{sev}"]}
            return url, payload
        if self.provider == "gitlab":
            proj = quote(str(self.project), safe="")
            url = f"{self.api_base}/api/v4/projects/{proj}/issues"
            payload = {"title": title, "description": body, "labels": f"security,web-sentinel,severity:{sev}"}
            return url, payload
        url = f"{self.api_base}/rest/api/2/issue"
        payload = {
            "fields": {
                "project": {"key": self.project},
                "summary": title,
                "description": body,
                "issuetype": {"name": "Bug"},
                "labels": ["security", "web-sentinel", f"severity-{sev}", f"ws-fp-{fp[:12]}"],
            }
        }
        return url, payload

    def export(
        self,
        target: str,
        findings: list,
        min_severity: str = "HIGH",
        max_issues: int = 15,
        dry_run: bool = False,
        org_name: str = "",
    ) -> dict:
        """Export eligible deduplicated findings and return structured summary."""
        eligible = _filter_exportable(findings, min_severity=min_severity, max_issues=max_issues)
        if not dry_run:
            self._validate_config()

        created = []
        skipped_duplicates = []
        errors = []
        preview = []

        if not eligible:
            return {
                "provider": self.provider,
                "dry_run": dry_run,
                "eligible": 0,
                "created_count": 0,
                "skipped_duplicates": 0,
                "errors": [],
                "created": [],
                "preview": [],
            }

        existing_fps = set()
        if not dry_run or self._has_minimal_config():
            with PersistentSession(timeout=self.timeout, proxy_url=self.proxy,
                                   user_agent=f"WebSentinel/{VERSION}", use_cookie_jar=False) as sess:
                if self._has_minimal_config():
                    existing_fps = self._fetch_existing_fingerprints(sess)

                for f in eligible:
                    fp = f["fingerprint"]
                    if fp in existing_fps or fp[:12] in existing_fps:
                        skipped_duplicates.append({"fingerprint": fp, "title": f.get("title")})
                        continue
                    url, payload = self._build_create_request(f, target, org_name=org_name)
                    if dry_run:
                        preview.append({
                            "fingerprint": fp,
                            "severity": f.get("severity"),
                            "title": build_issue_title(f, target),
                            "endpoint": url,
                        })
                        continue
                    try:
                        resp = sess.request(
                            "POST",
                            url,
                            headers=self._auth_headers(),
                            body=json.dumps(payload).encode("utf-8"),
                            follow_redirects=False,
                        )
                        if 200 <= resp["status"] < 300:
                            data = json.loads(resp["body"] or "{}")
                            issue_url = data.get("html_url") or data.get("web_url") or data.get("self") or data.get("key") or ""
                            created.append({
                                "fingerprint": fp,
                                "title": f.get("title"),
                                "severity": f.get("severity"),
                                "issue_url": issue_url,
                                "issue_id": data.get("number") or data.get("iid") or data.get("key") or data.get("id"),
                            })
                            existing_fps.add(fp)
                        else:
                            errors.append(f"{f.get('title')}: HTTP {resp['status']}")
                    except Exception as exc:
                        errors.append(f"{f.get('title')}: {type(exc).__name__}: {exc}")
        else:
            for f in eligible:
                preview.append({
                    "fingerprint": f["fingerprint"],
                    "severity": f.get("severity"),
                    "title": build_issue_title(f, target),
                })

        if created:
            print_info(f"Issue Exporter ({self.provider}): {len(created)} tiket dibuat, {len(skipped_duplicates)} duplikat dilewati.")
        return {
            "provider": self.provider,
            "dry_run": dry_run,
            "eligible": len(eligible),
            "created_count": len(created),
            "skipped_duplicates": len(skipped_duplicates),
            "errors": errors,
            "created": created,
            "preview": preview,
        }

    def _has_minimal_config(self) -> bool:
        if self.provider == "github":
            return bool(self.token and self.repo and "/" in self.repo)
        if self.provider == "gitlab":
            return bool(self.token and self.project)
        return bool(self.api_base and self.token and self.project)
