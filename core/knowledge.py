"""
Remediation knowledge base: maps Web-Sentinel finding types to OWASP / CWE
references and concrete fix guidance. Pure data, no network or side effects.

enrich_finding() attaches 'owasp', 'cwe', 'remediation' and 'references' to a
finding dict so Markdown / HTML / SARIF reports and the Web Dashboard render
client-ready guidance.
"""

KB = {
    "sql injection": {
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "remediation": (
            "Gunakan parameterized queries / prepared statements, jangan merangkai "
            "SQL dari input. Terapkan validasi tipe input dan prinsip least-privilege "
            "pada akun database."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        ],
    },
    "cross-site scripting": {
        "cwe": "CWE-79",
        "owasp": "A03:2021 Injection",
        "remediation": (
            "Lakukan output encoding sesuai konteks (HTML, atribut, JS, URL) dan "
            "terapkan Content-Security-Policy yang ketat. Hindari innerHTML untuk data "
            "tak tepercaya."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        ],
    },
    "server-side template injection": {
        "cwe": "CWE-1336",
        "owasp": "A03:2021 Injection",
        "remediation": (
            "Jangan masukkan input pengguna ke dalam template yang dievaluasi. Gunakan "
            "logic-less templating atau sandbox engine, dan pisahkan data dari template."
        ),
        "references": [
            "https://portswigger.net/web-security/server-side-template-injection",
        ],
    },
    "command injection": {
        "cwe": "CWE-78",
        "owasp": "A03:2021 Injection",
        "remediation": (
            "Hindari pemanggilan shell dengan input pengguna. Gunakan API yang memisahkan "
            "argumen (mis. list argv tanpa shell=True), allowlist nilai, dan escaping ketat."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
        ],
    },
    "path traversal": {
        "cwe": "CWE-22",
        "owasp": "A01:2021 Broken Access Control",
        "remediation": (
            "Kanonikalisasi path lalu pastikan tetap di dalam direktori yang diizinkan. "
            "Gunakan allowlist nama file dan tolak sekuens '../'."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
        ],
    },
    "open redirect": {
        "cwe": "CWE-601",
        "owasp": "A01:2021 Broken Access Control",
        "remediation": (
            "Jangan redirect ke URL dari input mentah. Gunakan allowlist tujuan atau "
            "peta token internal ke URL, dan tolak skema/host eksternal."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
        ],
    },
    "csrf": {
        "cwe": "CWE-352",
        "owasp": "A01:2021 Broken Access Control",
        "remediation": (
            "Tambahkan anti-CSRF token unik per sesi pada setiap form/endpoint yang mengubah state, "
            "dan setel flag SameSite=Lax atau Strict pada cookie sesi."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
        ],
    },
    "cors": {
        "cwe": "CWE-942",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": (
            "Jangan merefleksikan Origin sembarang dengan Access-Control-Allow-Credentials: "
            "true. Pakai allowlist origin eksplisit dan tolak Origin: null."
        ),
        "references": [
            "https://developer.mozilla.org/docs/Web/HTTP/CORS",
        ],
    },
    "clickjacking": {
        "cwe": "CWE-1021",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": (
            "Set X-Frame-Options: DENY atau SAMEORIGIN, dan "
            "Content-Security-Policy: frame-ancestors 'none'."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html",
        ],
    },
    "http methods": {
        "cwe": "CWE-16",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": "Nonaktifkan metode berisiko (TRACE/PUT/DELETE) di web server kecuali benar-benar diperlukan.",
        "references": [],
    },
    "weak security headers": {
        "cwe": "CWE-693",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": (
            "Perketat nilai security header yang lemah: hapus 'unsafe-inline'/'unsafe-eval' atau "
            "wildcard '*' dari CSP, set HSTS max-age >= 15552000 (6 bulan), dan pastikan X-Content-Type-Options: nosniff."
        ),
        "references": [
            "https://owasp.org/www-project-secure-headers/",
        ],
    },
    "security headers": {
        "cwe": "CWE-693",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": (
            "Tambahkan header keamanan yang hilang: HSTS, CSP, X-Content-Type-Options, "
            "X-Frame-Options, Referrer-Policy, Permissions-Policy."
        ),
        "references": [
            "https://owasp.org/www-project-secure-headers/",
        ],
    },
    "cookie": {
        "cwe": "CWE-614",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": "Set flag HttpOnly, Secure, dan SameSite pada cookie sesi.",
        "references": [],
    },
    "tls certificate": {
        "cwe": "CWE-295",
        "owasp": "A02:2021 Cryptographic Failures",
        "remediation": (
            "Perbarui sertifikat TLS yang kedaluwarsa/segera habis, gunakan CA tepercaya, "
            "pastikan hostname tercantum di SAN, dan aktifkan auto-renewal (mis. ACME/Let's Encrypt)."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
    },
    "tls protocol": {
        "cwe": "CWE-327",
        "owasp": "A02:2021 Cryptographic Failures",
        "remediation": (
            "Nonaktifkan TLS 1.0/1.1 dan cipher lemah (RC4, 3DES, NULL, EXPORT). "
            "Aktifkan TLS 1.2+ dengan AEAD cipher (AES-GCM / ChaCha20-Poly1305) dan TLS 1.3."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        ],
    },
    "dangling cname": {
        "cwe": "CWE-350",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": (
            "Hapus record DNS CNAME yang menunjuk ke layanan cloud yang tidak lagi diklaim "
            "atau klaim ulang resource pada penyedia layanan terkait."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover",
        ],
    },
    "dns email": {
        "cwe": "CWE-290",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": (
            "Konfigurasikan DNS SPF (-all atau ~all), DMARC (_dmarc dengan p=quarantine/reject), "
            "DKIM, dan CAA record untuk mencegah spoofing email dan penerbitan sertifikat tak sah."
        ),
        "references": [
            "https://dmarc.org/overview/",
        ],
    },
    "api schema": {
        "cwe": "CWE-200",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": (
            "Batasi akses ke dokumen OpenAPI/Swagger dan GraphQL introspection di lingkungan produksi, "
            "dan pastikan setiap endpoint menerapkan autentikasi serta otorisasi eksplisit."
        ),
        "references": [
            "https://owasp.org/API-Security/",
        ],
    },
    "sourcemap": {
        "cwe": "CWE-540",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": "Jangan deploy file .js.map ke produksi; ia membocorkan struktur & kode sumber asli.",
        "references": [],
    },
    "exposure": {
        "cwe": "CWE-200",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": (
            "Hapus file/endpoint sensitif dari akar web, batasi akses, dan rotasi kredensial "
            "yang mungkin sudah bocor."
        ),
        "references": [],
    },
    "hardcoded secret": {
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "remediation": (
            "Jangan menaruh kredensial di kode frontend/JS. Pindahkan ke server, gunakan "
            "variabel lingkungan atau secret manager, dan rotasi kunci yang sudah bocor."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        ],
    },
    "cve": {
        "cwe": "CWE-1035",
        "owasp": "A06:2021 Vulnerable and Outdated Components",
        "remediation": "Perbarui komponen ke versi yang sudah dipatch dan pantau advisory keamanan.",
        "references": [
            "https://owasp.org/www-project-dependency-check/",
        ],
    },
}

_MATCH_ORDER = [
    ("server-side template injection", ("template injection", "ssti")),
    ("command injection", ("command injection", "os command", "remote code")),
    ("sql injection", ("sql injection", "sqli")),
    ("cross-site scripting", ("cross-site scripting", "xss")),
    ("path traversal", ("path traversal", "lfi", "local file inclusion")),
    ("open redirect", ("open redirect",)),
    ("csrf", ("csrf", "anti-csrf", "cross-site request forgery")),
    ("cors", ("cors",)),
    ("clickjacking", ("clickjacking",)),
    ("http methods", ("http method", "trace method")),
    ("dangling cname", ("dangling cname", "subdomain takeover")),
    ("dns email", ("spf", "dmarc", "caa record", "dns security", "email security")),
    ("tls certificate", ("certificate", "sertifikat", "tls cert", "expired cert", "self-signed")),
    ("tls protocol", ("tls ", "ssl ", "weak cipher", "deprecated protocol")),
    ("weak security headers", ("weak security header", "weak csp", "weak hsts", "permissive csp")),
    ("hardcoded secret", ("hardcoded secret",)),
    ("sourcemap", ("sourcemap", "source map")),
    ("api schema", ("openapi", "swagger", "graphql", "api schema")),
    ("security headers", ("security header", "recommended security headers")),
    ("cookie", ("cookie",)),
    ("cve", ("cve", "advisory", "known vuln")),
    ("exposure", ("exposure", "leak", "exposed", "disclosure", "public", "open ",
                  ".env", ".git", "backup", "actuator", "registry", "introspection")),
]


def classify(title: str, module: str = "", detail: str = "") -> str:
    """Return the KB key best matching a finding, or '' if none."""
    hay = f"{title} {module} {detail}".lower()
    for key, needles in _MATCH_ORDER:
        if any(n in hay for n in needles):
            return key
    return ""


def enrich_finding(finding: dict) -> dict:
    """Attach owasp/cwe/remediation/references to a finding (in place) and return it."""
    if finding.get("remediation"):
        return finding
    key = classify(finding.get("title", ""), finding.get("module", ""), finding.get("detail", ""))
    kb = KB.get(key)
    if kb:
        finding.setdefault("cwe", kb["cwe"])
        finding.setdefault("owasp", kb["owasp"])
        finding.setdefault("remediation", kb["remediation"])
        finding.setdefault("references", list(kb["references"]))
    else:
        finding.setdefault("cwe", "")
        finding.setdefault("owasp", "")
        finding.setdefault("remediation", "")
        finding.setdefault("references", [])
    return finding
