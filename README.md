# Web-Sentinel 🛡️

**Web-Sentinel** adalah toolkit audit keamanan, pengintaian (*reconnaissance*), dan pemindai celah keamanan web (*DAST*) berbasis Python dengan arsitektur **Zero External Dependencies** (Python Standard Library murni). Dapat langsung dijalankan di Termux Android, Linux, macOS, dan Windows tanpa instalasi `pip` tambahan.

---

## ⚡ Fitur Utama & Modul Lengkap

1. **Subdomain Enumeration (Opsi 1):**
   * Pengumpulan pasif multi-sumber tanpa API key: *Certificate Transparency* (`crt.sh`), **Wayback Machine**, **AlienVault OTX**, **HackerTarget**, dan **RapidDNS**.
   * Deteksi **Wildcard DNS** otomatis dan resolusi aktif multi-threading.
   * **Korelasi pipeline:** subdomain hidup otomatis ikut di-scan (Template + Headers, dibatasi `--max-sub-scan`), dan URL historis Wayback menjadi umpan vektor DAST.

2. **Open Ports & Service Scanner (Opsi 2):**
   * Memindai port web dan infrastruktur populer (21, 22, 80, 443, 3306, 5432, 6379, 8080, 9200, dll.).
   * **Banner-First Probe:** membaca banner awal dari daemon (SSH/FTP/SMTP) sebelum mengirim probe protokol (HTTP/TLS/Redis).

3. **Security Headers, WAF, Cookie Flags & Tech Versions (Opsi 3):**
   * Audit *security headers* (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).
   * Deteksi **WAF** (Cloudflare, AWS WAF, Akamai, Imperva, Sucuri, F5 ASM, ModSecurity) serta flag cookie (`HttpOnly`, `Secure`, `SameSite`).
   * Ekstraksi versi server banner dan pustaka JS frontend (`jquery`, `bootstrap`, dll.) untuk dihubungkan ke `OSV.dev`.

4. **Web Spider & Crawler (Opsi 4):**
   * Mengikuti redirect awal secara terkontrol dan mem-parse HTML link, `<form>` (`<input>`, `<textarea>`, `<select>`), serta file **JavaScript eksternal**.
   * Mengekstrak endpoint API tersembunyi dan memeriksa keterbukaan **SourceMap (`.js.map`)**.

5. **Sensitive Files & Directory Fuzzer (Opsi 5):**
   * Dioptimalkan dengan **HTTP Keep-Alive Connection Pooling**, **Smart Heuristics**, dan **Soft-404 Baseline Calibration** untuk menekan *false positive*.
   * Mendukung custom wordlist (`-w /path/to/wordlist.txt`).

6. **Web Misconfiguration Audit (Opsi 6):**
   * **CORS Audit:** uji refleksi origin liar & `Origin: null` beserta `Access-Control-Allow-Credentials`.
   * **Clickjacking Audit:** cek header `X-Frame-Options` dan `CSP frame-ancestors`.
   * **HTTP Methods:** uji `OPTIONS` / `TRACE` berisiko.

7. **Critical & High Vulnerability Scanner (Opsi 7 — Template Engine):**
   * Sistem template JSON terinspirasi *Nuclei* dengan matcher `status`, `word`, `header`, `regex`, `negative`, dan **extractor** (mis. ambil versi Jenkins/Kubernetes atau AWS key dari response).
   * Koleksi **27 template** mencakup `.env`/`.git`/backup leak, Docker Registry, Elasticsearch, Firebase, GraphQL, Spring Actuator (termasuk heapdump), Laravel debug, Jenkins, Grafana, phpMyAdmin/Adminer, Kubernetes API, AWS credentials, SSH private key, `.DS_Store`, Prometheus metrics, WordPress enum, dan lainnya.

8. **Threat Intelligence & CVE Hunter (Opsi 8):**
   * Integrasi **Shodan InternetDB** (tanpa API key) untuk port terbuka, CPEs, dan CVE historis pada IP target.
   * Integrasi **OSV.dev** otomatis; **severity CVE dihitung dari skor CVSS asli** (bukan label tetap), jadi laporan tidak melebih-lebihkan risiko.

9. **Active DAST Injection Audit (Opsi 9):**
   * Terhubung langsung ke hasil **Crawler** (+ URL historis Wayback): menguji endpoint berparameter asli dan HTML `<form>` (`GET` & `POST`), plus parameter fallback.
   * Cek **SQL Injection** (error-based, **boolean-blind**, **time-blind**), **Reflected XSS**, **Path Traversal / LFI**, **Open Redirect**, **SSTI**, dan **OS Command Injection (time-based)**.
   * Uji time-based bersifat **non-destruktif** (hanya `sleep`) dan **dikonfirmasi ulang** untuk menekan false positive; bisa dimatikan dengan `--no-blind`.
   * **Scope control:** `--exclude '<glob>'` menjaga crawler & DAST menjauhi path berbahaya (mis. `/logout`, `/admin/delete*`).

10. **Authenticated Scan, Proxy & Kontrol Rate-Limit:**
    * Mendukung `-H` (custom header berulang), `--cookie`, `--threads`, `--timeout`, `--delay`, serta `-p` (Burp Suite / OWASP ZAP HTTP & HTTPS CONNECT tunneling) di seluruh modul HTTP.

11. **Executive Reports (Opsi 12 — Markdown, JSON, HTML & SARIF):**
    * Export ke **Markdown (`.md`)**, **JSON (`.json`)**, **Executive HTML (`.html`)**, dan **SARIF 2.1.0 (`.sarif`)** untuk GitHub Code Scanning / CI.
    * Setiap temuan diperkaya **pemetaan OWASP Top 10 & CWE** plus **panduan remediasi** siap serah ke klien.
    * **CI/CD:** `--fail-on critical|high|medium|low` membuat exit code ≠ 0 bila ada temuan di atas ambang; `-l targets.txt` untuk scan massal.
    * **Notifikasi:** `--notify telegram|discord|all` mengirim ringkasan + temuan teratas (kredensial via env `WEBSENTINEL_TELEGRAM_TOKEN`/`_CHAT`, `WEBSENTINEL_DISCORD_WEBHOOK`).

12. **Web Dashboard Interaktif (`--web`):**
    * UI berbasis browser (tetap **zero dependency**) untuk memilih modul via preset, mengatur scope/opsi, memantau **konsol live**, menghentikan scan, dan menjelajah hasil.
    * Temuan teragregasi dengan **OWASP/CWE + panduan perbaikan**, filter severity/modul, pencarian & sorting; tampilan khusus per modul; unduh MD/JSON/HTML/**SARIF**.
    * **Bandingkan antar-scan:** lihat temuan **baru**, **sudah diperbaiki**, dan yang **memburuk** dibanding laporan sebelumnya; riwayat laporan dan katalog template.
    * Aman secara default: bind ke `127.0.0.1`, validasi Host header (anti DNS-rebinding), proteksi CSRF, dan seluruh data hasil scan dirender sebagai teks.

---

## 📦 Instalasi

```bash
# Dari PyPI (setelah rilis)
pip install web-sentinel

# Atau langsung dari source
git clone https://github.com/anggalabs/web-sentinel.git
cd web-sentinel
pip install .
```

Tanpa instalasi pun bisa langsung dijalankan (zero dependency, Python ≥ 3.8):

```bash
python sentinel.py --help
```

---

## 💻 Cara Menggunakan

### 1. Mode Menu Interaktif
```bash
web-sentinel
```

### 2. Mode Web Dashboard
```bash
web-sentinel --web                    # buka http://127.0.0.1:8765 di browser
web-sentinel --web --port 9000 --no-browser -o hasil_audit
```
Pintasan keyboard: `N` scan baru · `S` pemindaian · `R` laporan · `T` template · `/` cari · `1`–`4` pindah tab · `?` bantuan.
URL menyimpan tab & modul yang sedang dibuka, jadi tombol back, refresh, dan bookmark kembali ke tampilan yang sama.

> Dashboard tidak memiliki autentikasi. Gunakan `--host 0.0.0.0` hanya di jaringan tepercaya.

### 3. Mode Command-Line Arguments (Otomasi)
```bash
# Full Automated Scan (Pipeline 1-9 + Laporan MD/JSON/HTML)
web-sentinel -t target.com --all

# Scan dengan Auth Cookie/Header + Rate Limit Delay + Custom Output
web-sentinel -t https://target.com -m 3,4,5,7,9 -H "Authorization: Bearer TOKEN" --cookie "sid=abc" --delay 0.2 -o hasil_audit

# Menggunakan Custom Wordlist + Burp Suite / OWASP ZAP Proxy
web-sentinel -t target.com -m 5 -w /path/to/common.txt -p http://127.0.0.1:8080

# Export HTML Executive Report saja
web-sentinel -t target.com -m 3,6,7 --format html

# Scan massal + scope exclude + matikan uji blind (lebih cepat)
web-sentinel -l targets.txt --all --exclude "/logout" --exclude "/admin/delete*" --no-blind

# Pipeline CI/CD: SARIF untuk GitHub Code Scanning + gagal bila ada temuan HIGH+
web-sentinel -t target.com --all --format sarif --fail-on high -o reports

# Kirim ringkasan hasil ke Discord/Telegram setelah scan
export WEBSENTINEL_DISCORD_WEBHOOK="https://discord.com/api/webhooks/..."
web-sentinel -t target.com --all --notify discord
```

---

## 🧪 Menjalankan Test Suite (Offline)
Seluruh modul diuji secara offline menggunakan local mock HTTP server (`http.server`) tanpa butuh akses internet:
```bash
python3 -m unittest discover -s tests -v
```

---

## 📁 Struktur Direktori
```text
web-sentinel/
├── sentinel.py               # CLI, pipeline correlation & menu interaktif
├── setup.py / pyproject.toml # Konfigurasi instalasi package
├── .github/workflows/ci.yml  # Automated CI syntax + unit test pipeline
├── core/
│   ├── http_client.py        # Keep-Alive, Redirect, Rate-Limit, Headers & Proxy tunneling
│   ├── config.py             # Konfigurasi port, WAF signatures, wordlist loader
│   ├── ui.py                 # ANSI colors, dynamic ASCII tables & UTF-8 output fix
│   ├── knowledge.py          # Pemetaan OWASP/CWE + panduan remediasi per temuan
│   ├── diff.py               # Pembanding antar-scan (new/fixed/regressed)
│   ├── notify.py             # Notifikasi Telegram & Discord
│   └── reporter.py           # Generator laporan Markdown, JSON, HTML & SARIF
├── modules/
│   ├── subdomains.py         # Pasif CT logs & wildcard-safe DNS resolution
│   ├── osint_sources.py      # Wayback, OTX, HackerTarget & RapidDNS (pasif, no-key)
│   ├── ports.py              # Banner-first TCP port scanner
│   ├── headers_tech.py       # Security headers, WAF, cookies & version extraction
│   ├── crawler.py            # Web spider: HTML, forms, external JS & SourceMaps
│   ├── fuzzer.py             # Keep-Alive fuzzer dengan Soft-404 calibration
│   ├── misconfigs.py         # CORS, Clickjacking & HTTP methods audit
│   ├── templates_scanner.py  # Template engine (status/word/header/regex/negative/extractor)
│   ├── threat_intel.py       # Shodan InternetDB & OSV.dev CVE hunter (severity CVSS)
│   └── dast_scanner.py       # Active DAST: SQLi (error/blind), XSS, LFI, redirect, SSTI, cmd injection
├── webui/
│   ├── server.py             # Web dashboard: HTTP API, job queue & live console capture
│   └── static/               # SPA (index.html, app.js, style.css) tanpa CDN/eksternal
├── templates/                # Koleksi rule deteksi JSON (27 Templates)
├── tests/                    # Offline unit & end-to-end tests
└── reports/                  # Output laporan hasil scan
```
