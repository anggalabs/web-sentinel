# Changelog

All notable changes to Web-Sentinel are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/) and the project uses [Semantic Versioning](https://semver.org/).

## [3.2.1] - 2026-12-07

### Changed
- Rewrote the README and project documentation in professional English (the PyPI project
  page updates with this release, since package metadata is immutable per version).

## [3.2.0] - 2026-12-07

### Added
- **Web Dashboard** (`--web`): interactive, zero-dependency browser UI with module presets, live console, cancel, aggregated findings (filter/search/sort), per-module views, saved-report browser, template catalog, keyboard shortcuts, and deep-linkable tabs.
- **Scan-to-scan comparison**: see new / fixed / regressed findings versus a previous report, in the dashboard and via `core/diff`.
- **Passive OSINT sources** (no API key): Wayback Machine, AlienVault OTX, HackerTarget, RapidDNS. Historical Wayback URLs feed the DAST module.
- **Subdomain deep scan**: live subdomains are auto-scanned with Template + Headers audits, bounded by `--max-sub-scan`.
- **Expanded DAST**: blind time-based & boolean SQL injection, Server-Side Template Injection (SSTI), and time-based OS command injection — all non-destructive (sleep/arithmetic only) with re-confirmation to cut false positives. Toggle with `--no-blind`.
- **Detection templates**: 15 → 27, plus matcher **extractors** (pull versions/keys from responses). New rules cover Laravel debug, Jenkins, Grafana, phpMyAdmin/Adminer, Kubernetes API, AWS credentials, SSH private keys, Spring Actuator heapdump, `.DS_Store`, Prometheus metrics, and more.
- **Remediation knowledge base**: every finding is enriched with OWASP Top 10 + CWE references and fix guidance (Markdown, HTML, and dashboard).
- **SARIF 2.1.0 export** (`--format sarif`) for GitHub code scanning / CI ingestion.
- **CI/CD controls**: `--fail-on {critical,high,medium,low}` sets a non-zero exit code; `-l/--list` for bulk multi-target scans.
- **Scope control**: `--exclude '<glob>'` keeps the crawler and DAST away from dangerous paths (e.g. `/logout`).
- **Notifications**: `--notify telegram|discord|all` sends a scan summary (credentials via environment variables).

### Changed
- CVE severity is now derived from the real OSV CVSS score instead of a hardcoded `HIGH`.
- Directory-fuzzer hits are aggregated into the normalized findings list.
- Packaging moved to PEP 621 `pyproject.toml` (single source of truth); `setup.py` removed.

### Fixed
- `pip install` now ships `core`, `modules`, `webui/static`, and all templates, and the console entry point works from an installed package.
- UTF-8 output is forced, preventing `UnicodeEncodeError` on legacy Windows consoles and when output is piped to a file.

## [3.1.0] - 2026

### Added
- Unified Keep-Alive HTTP client, Soft-404 calibration, correlated crawler → DAST → CVE pipeline, HTML report, and the offline test suite.

[3.2.1]: https://github.com/anggalabs/web-sentinel/releases/tag/v3.2.1
[3.2.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v3.2.0
[3.1.0]: https://github.com/anggalabs/web-sentinel/releases/tag/v3.1.0
