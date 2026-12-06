"""
Remediation knowledge base: maps Web-Sentinel finding types to OWASP / CWE
references and concrete fix guidance. Pure data, no network or side effects.

enrich_finding() attaches 'owasp', 'cwe', 'remediation' and 'references' to a
finding dict so Markdown / HTML / SARIF reports can render client-ready output.
"""

# Keyed by a normalized finding signature. Each entry is portable across report formats.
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
    "sourcemap": {
        "cwe": "CWE-540",
        "owasp": "A05:2021 Security Misconfiguration",
        "remediation": "Jangan deploy file .js.map ke produksi; ia membocorkan struktur & kode sumber asli.",
        "references": [],
    },
    "exposure": {  # generic info disclosure (.env, .git, backups, actuator, dll.)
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

# Order matters: more specific signatures first.
_MATCH_ORDER = [
    ("server-side template injection", ("template injection", "ssti")),
    ("command injection", ("command injection", "os command", "remote code")),
    ("sql injection", ("sql injection", "sqli")),
    ("cross-site scripting", ("cross-site scripting", "xss")),
    ("path traversal", ("path traversal", "lfi", "local file inclusion")),
    ("open redirect", ("open redirect",)),
    ("cors", ("cors",)),
    ("clickjacking", ("clickjacking",)),
    ("http methods", ("http method", "trace method")),
    ("hardcoded secret", ("hardcoded secret",)),
    ("sourcemap", ("sourcemap", "source map")),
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
