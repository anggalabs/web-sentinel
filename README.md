# Web-Sentinel 🛡️

**Web-Sentinel** adalah toolkit audit keamanan, pengintaian (*reconnaissance*), dan pemindai celah keamanan web (*DAST*) berbasis Python dengan arsitektur **Zero External Dependencies** (Python Standard Library murni). Dapat langsung dijalankan di Termux Android, Linux, macOS, dan Windows tanpa instalasi `pip` tambahan.

---

## ⚡ Fitur Utama & Modul Lengkap

1. **Subdomain Enumeration (Opsi 1):**
   * Pengumpulan pasif dari *Certificate Transparency* (`crt.sh`) dengan validasi batas subdomain yang ketat.
   * Deteksi **Wildcard DNS** otomatis dan resolusi aktif multi-threading.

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
   * Sistem template JSON terinspirasi *Nuclei* dengan matcher `status`, `word`, `header`, `regex`, dan `negative`.
   * Koleksi 15+ template mencakup `.env` leak, `.git/config`, `.git/HEAD`, `.gitlab-ci.yml`, `/backup.sql`, `/server-status`, Docker Registry v2, Elasticsearch, Firebase DB publik, GraphQL Introspection, Spring Boot Actuator, WordPress REST user enum, dan validasi `Location` Open Redirect.

8. **Threat Intelligence & CVE Hunter (Opsi 8):**
   * Integrasi **Shodan InternetDB** (tanpa API key) untuk port terbuka, CPEs, dan CVE historis pada IP target.
   * Integrasi **OSV.dev** otomatis berdasarkan versi paket yang terdeteksi pada Modul 3.

9. **Active DAST Injection Audit (Opsi 9):**
   * Terhubung langsung ke hasil **Crawler**: menguji endpoint berparameter asli dan HTML `<form>` (`GET` & `POST`), plus parameter fallback.
   * Cek anomali **SQL Injection (Error-Based)**, **Reflected XSS Canary**, **Path Traversal / LFI**, dan **Open Redirect** via header `Location`.

10. **Authenticated Scan, Proxy & Kontrol Rate-Limit:**
    * Mendukung `-H` (custom header berulang), `--cookie`, `--threads`, `--timeout`, `--delay`, serta `-p` (Burp Suite / OWASP ZAP HTTP & HTTPS CONNECT tunneling) di seluruh modul HTTP.

11. **Executive Reports (Opsi 12 — Markdown, JSON & HTML):**
    * Export otomatis atau manual ke format **Markdown (`.md`)**, **JSON (`.json`)**, dan **Executive HTML Report (`.html`)** lengkap dengan ringkasan severity dan filename bertimestamp di `-o/--output`.

12. **Web Dashboard Interaktif (`--web`):**
    * UI berbasis browser (tetap **zero dependency**) untuk memilih modul via preset, memantau **konsol live**, menghentikan scan, dan menjelajah hasil.
    * Temuan teragregasi dengan filter severity/modul, pencarian & sorting; tampilan khusus per modul; riwayat laporan dan katalog template.
    * Aman secara default: bind ke `127.0.0.1`, validasi Host header (anti DNS-rebinding), proteksi CSRF, dan seluruh data hasil scan dirender sebagai teks.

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
│   ├── ui.py                 # ANSI colors & dynamic ASCII tables
│   └── reporter.py           # Generator laporan Markdown, JSON & Executive HTML
├── modules/
│   ├── subdomains.py         # Pasif CT logs & wildcard-safe DNS resolution
│   ├── ports.py              # Banner-first TCP port scanner
│   ├── headers_tech.py       # Security headers, WAF, cookies & version extraction
│   ├── crawler.py            # Web spider: HTML, forms, external JS & SourceMaps
│   ├── fuzzer.py             # Keep-Alive fuzzer dengan Soft-404 calibration
│   ├── misconfigs.py         # CORS, Clickjacking & HTTP methods audit
│   ├── templates_scanner.py  # Template engine (status/word/header/regex/negative)
│   ├── threat_intel.py       # Shodan InternetDB & OSV.dev CVE hunter
│   └── dast_scanner.py       # Active DAST: SQLi, XSS Canary, LFI, Open Redirect (GET/POST)
├── webui/
│   ├── server.py             # Web dashboard: HTTP API, job queue & live console capture
│   └── static/               # SPA (index.html, app.js, style.css) tanpa CDN/eksternal
├── templates/                # Koleksi rule deteksi JSON (15 Templates)
├── tests/                    # Offline unit & end-to-end tests
└── reports/                  # Output laporan hasil scan
```
