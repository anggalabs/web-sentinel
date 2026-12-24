"""
Enterprise Remediation & Compliance Knowledge Base.

Maps Web-Sentinel finding categories to:
- OWASP Top 10 (2021)
- OWASP API Security Top 10 (2023)
- OWASP ASVS v4.0 control IDs
- CWE identifiers & CVSS 3.1 baseline scores
- Actionable remediation guidance & authoritative references
"""

KB = {
    "sql injection": {
        "cwe": "CWE-89",
        "owasp": "A03:2021 Injection",
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V5.3.4",
        "cvss_score": 9.8,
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
        "owasp_api": "",
        "asvs": "V5.3.3",
        "cvss_score": 6.1,
        "remediation": (
            "Lakukan output encoding sesuai konteks (HTML, atribut, JS, URL) dan "
            "terapkan Content-Security-Policy yang ketat. Hindari innerHTML untuk data "
            "tak tepercaya."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        ],
    },
    "dom sink": {
        "cwe": "CWE-79",
        "owasp": "A03:2021 Injection",
        "owasp_api": "",
        "asvs": "V5.3.6",
        "cvss_score": 6.1,
        "remediation": (
            "Hindari mengalirkan data dari location.search/hash ke innerHTML, document.write, "
            "eval, atau dangerouslySetInnerHTML. Gunakan textContent atau sanitizer seperti DOMPurify."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
        ],
    },
    "server-side template injection": {
        "cwe": "CWE-1336",
        "owasp": "A03:2021 Injection",
        "owasp_api": "",
        "asvs": "V5.2.5",
        "cvss_score": 9.8,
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
        "owasp_api": "",
        "asvs": "V5.3.8",
        "cvss_score": 9.8,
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
        "owasp_api": "API1:2023 Broken Object Level Authorization",
        "asvs": "V12.3.1",
        "cvss_score": 8.6,
        "remediation": (
            "Kanonikalisasi path lalu pastikan tetap di dalam direktori yang diizinkan. "
            "Gunakan allowlist nama file dan tolak sekuens '../'."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html",
        ],
    },
    "ssrf": {
        "cwe": "CWE-918",
        "owasp": "A10:2021 Server-Side Request Forgery (SSRF)",
        "owasp_api": "API7:2023 Server Side Request Forgery",
        "asvs": "V12.6.1",
        "cvss_score": 8.6,
        "remediation": (
            "Validasi dan allowlist domain/skema URL keluar di sisi server, blokir IP privat/"
            "loopback/link-local (169.254.169.254), dan nonaktifkan redirect pada HTTP client internal."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
        ],
    },
    "xxe": {
        "cwe": "CWE-611",
        "owasp": "A05:2021 Security Misconfiguration",
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V5.5.2",
        "cvss_score": 8.2,
        "remediation": (
            "Nonaktifkan resolusi External Entities (DTD/XXE) pada parser XML di aplikasi "
            "(mis. disallow-doctype-decl / defusedxml)."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
        ],
    },
    "bola": {
        "cwe": "CWE-639",
        "owasp": "A01:2021 Broken Access Control",
        "owasp_api": "API1:2023 Broken Object Level Authorization",
        "asvs": "V4.2.1",
        "cvss_score": 8.2,
        "remediation": (
            "Verifikasi kepemilikan objek terhadap ID pengguna/tenant pada setiap akses record "
            "di server (object-level check), jangan hanya mengandalkan ID acak atau autentikasi login."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
        ],
    },
    "bfla": {
        "cwe": "CWE-285",
        "owasp": "A01:2021 Broken Access Control",
        "owasp_api": "API5:2023 Broken Function Level Authorization",
        "asvs": "V4.1.3",
        "cvss_score": 8.2,
        "remediation": (
            "Terapkan otorisasi berbasis peran/fungsi secara eksplisit di setiap metode HTTP "
            "(POST/PUT/PATCH/DELETE) dan endpoint administratif dengan prinsip deny-by-default."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",
        ],
    },
    "broken access control": {
        "cwe": "CWE-284",
        "owasp": "A01:2021 Broken Access Control",
        "owasp_api": "API1:2023 Broken Object Level Authorization",
        "asvs": "V4.1.1",
        "cvss_score": 7.5,
        "remediation": (
            "Terapkan pemeriksaan autentikasi dan otorisasi berbasis peran/kepemilikan di sisi "
            "server pada setiap endpoint sensitif dan API; terapkan prinsip deny-by-default."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
        ],
    },
    "jwt hygiene": {
        "cwe": "CWE-347",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "owasp_api": "API2:2023 Broken Authentication",
        "asvs": "V3.5.3",
        "cvss_score": 7.5,
        "remediation": (
            "Tetapkan allowlist algoritma JWT secara eksplisit (tolak alg=none), wajibkan "
            "klaim exp berumur pendek dengan refresh rotation, dan jangan simpan PII/rahasia di payload JWT."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html",
        ],
    },
    "session fixation": {
        "cwe": "CWE-384",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "owasp_api": "API2:2023 Broken Authentication",
        "asvs": "V3.2.1",
        "cvss_score": 7.5,
        "remediation": (
            "Regenerasi session identifier secara kriptografis setiap kali autentikasi berhasil "
            "atau terjadi perubahan level hak akses, dan invalidasi session ID pra-login."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        ],
    },
    "session replay": {
        "cwe": "CWE-613",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "owasp_api": "API2:2023 Broken Authentication",
        "asvs": "V3.3.1",
        "cvss_score": 7.1,
        "remediation": (
            "Hancurkan state sesi di server saat logout dan terapkan token revocation / denylist "
            "(atau short-lived access token + refresh rotation) agar sesi/token lama tidak dapat di-replay."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        ],
    },
    "jwks private key": {
        "cwe": "CWE-321",
        "owasp": "A02:2021 Cryptographic Failures",
        "owasp_api": "API2:2023 Broken Authentication",
        "asvs": "V6.4.1",
        "cvss_score": 9.8,
        "remediation": (
            "Hapus segera kunci privat (d/p/q/dp/dq/qi) dan kunci simetris (kty=oct / k) dari endpoint JWKS publik. "
            "Publikasikan hanya parameter kunci publik (n/e atau x/y) dan rotasi seluruh signing key terkait."
        ),
        "references": [
            "https://datatracker.ietf.org/doc/html/rfc7517",
        ],
    },
    "oauth oidc": {
        "cwe": "CWE-287",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "owasp_api": "API2:2023 Broken Authentication",
        "asvs": "V3.5.2",
        "cvss_score": 6.5,
        "remediation": (
            "Gunakan Authorization Code Flow dengan PKCE (S256) sesuai OAuth 2.1 / RFC 9700, nonaktifkan "
            "Implicit Flow & ROPC grant, tolak alg=none, dan pastikan seluruh endpoint OAuth/OIDC memakai HTTPS."
        ),
        "references": [
            "https://datatracker.ietf.org/doc/html/rfc9700",
        ],
    },
    "websocket origin": {
        "cwe": "CWE-1385",
        "owasp": "A01:2021 Broken Access Control",
        "owasp_api": "API2:2023 Broken Authentication",
        "asvs": "V13.1.5",
        "cvss_score": 7.5,
        "remediation": (
            "Validasi header Origin secara ketat terhadap allowlist origin tepercaya pada setiap handshake WebSocket "
            "(HTTP 101 Upgrade), serta terapkan token autentikasi atau anti-CSRF token selain cookie sesi."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/WebSocket_Security_Cheat_Sheet.html",
        ],
    },
    "excessive data exposure": {
        "cwe": "CWE-213",
        "owasp": "A01:2021 Broken Access Control",
        "owasp_api": "API3:2023 Broken Object Property Level Authorization",
        "asvs": "V8.2.3",
        "cvss_score": 7.5,
        "remediation": (
            "Gunakan DTO / allowlist field respons secara eksplisit pada setiap serializer API agar properti internal "
            "atau sensitif (password hash, secret, token, PII internal) tidak ikut dikembalikan ke klien."
        ),
        "references": [
            "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
        ],
    },
    "host header": {
        "cwe": "CWE-644",
        "owasp": "A05:2021 Security Misconfiguration",
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V14.4.7",
        "cvss_score": 5.4,
        "remediation": (
            "Validasi header Host terhadap allowlist hostname resmi di reverse proxy/aplikasi, abaikan header "
            "X-Forwarded-Host dari sumber tidak tepercaya, dan gunakan base URL terkonfigurasi untuk link absolut."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html",
        ],
    },
    "cache control": {
        "cwe": "CWE-524",
        "owasp": "A05:2021 Security Misconfiguration",
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V8.2.1",
        "cvss_score": 4.3,
        "remediation": (
            "Tambahkan header 'Cache-Control: no-store, private' pada seluruh respons API atau halaman terautentikasi "
            "yang memuat data pengguna sensitif agar tidak tersimpan di cache perantara atau browser bersama."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        ],
    },
    "open redirect": {
        "cwe": "CWE-601",
        "owasp": "A01:2021 Broken Access Control",
        "owasp_api": "",
        "asvs": "V5.1.5",
        "cvss_score": 6.1,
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
        "owasp_api": "",
        "asvs": "V4.2.2",
        "cvss_score": 4.3,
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
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V14.5.3",
        "cvss_score": 7.5,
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
        "owasp_api": "",
        "asvs": "V14.4.7",
        "cvss_score": 4.3,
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
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V14.5.1",
        "cvss_score": 4.3,
        "remediation": "Nonaktifkan metode berisiko (TRACE/PUT/DELETE) di web server kecuali benar-benar diperlukan.",
        "references": [],
    },
    "weak security headers": {
        "cwe": "CWE-693",
        "owasp": "A05:2021 Security Misconfiguration",
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V14.4.3",
        "cvss_score": 4.3,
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
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V14.4.1",
        "cvss_score": 3.7,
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
        "owasp_api": "",
        "asvs": "V3.4.1",
        "cvss_score": 3.7,
        "remediation": "Set flag HttpOnly, Secure, dan SameSite pada cookie sesi.",
        "references": [],
    },
    "tls certificate": {
        "cwe": "CWE-295",
        "owasp": "A02:2021 Cryptographic Failures",
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V9.1.1",
        "cvss_score": 7.4,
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
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V9.1.2",
        "cvss_score": 7.4,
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
        "owasp_api": "",
        "asvs": "V14.1.4",
        "cvss_score": 7.5,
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
        "owasp_api": "",
        "asvs": "V14.1.1",
        "cvss_score": 4.3,
        "remediation": (
            "Konfigurasikan DNS SPF (-all atau ~all), DMARC (_dmarc dengan p=quarantine/reject), "
            "DKIM, dan CAA record untuk mencegah spoofing email dan penerbitan sertifikat tak sah."
        ),
        "references": [
            "https://dmarc.org/overview/",
        ],
    },
    "graphql": {
        "cwe": "CWE-200",
        "owasp": "A05:2021 Security Misconfiguration",
        "owasp_api": "API4:2023 Unrestricted Resource Consumption",
        "asvs": "V13.4.1",
        "cvss_score": 5.3,
        "remediation": (
            "Nonaktifkan GraphQL introspection & field suggestion di produksi, batasi query depth/"
            "complexity, dan terapkan batas jumlah query batching per request."
        ),
        "references": [
            "https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html",
        ],
    },
    "api schema": {
        "cwe": "CWE-200",
        "owasp": "A05:2021 Security Misconfiguration",
        "owasp_api": "API9:2023 Improper Inventory Management",
        "asvs": "V13.1.1",
        "cvss_score": 5.3,
        "remediation": (
            "Batasi akses ke dokumen OpenAPI/Swagger di produksi dan pastikan seluruh operasi "
            "write/sensitif mendeklarasikan serta menerapkan skema autentikasi eksplisit."
        ),
        "references": [
            "https://owasp.org/API-Security/",
        ],
    },
    "sourcemap": {
        "cwe": "CWE-540",
        "owasp": "A05:2021 Security Misconfiguration",
        "owasp_api": "",
        "asvs": "V14.2.1",
        "cvss_score": 5.3,
        "remediation": "Jangan deploy file .js.map ke produksi; ia membocorkan struktur & kode sumber asli.",
        "references": [],
    },
    "directory listing": {
        "cwe": "CWE-548",
        "owasp": "A05:2021 Security Misconfiguration",
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V14.3.2",
        "cvss_score": 5.3,
        "remediation": (
            "Nonaktifkan autoindex / directory listing di web server atau middleware static file "
            "(mis. 'autoindex off' di Nginx atau 'Options -Indexes' di Apache)."
        ),
        "references": [
            "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
        ],
    },
    "exposure": {
        "cwe": "CWE-200",
        "owasp": "A05:2021 Security Misconfiguration",
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "V14.3.3",
        "cvss_score": 7.5,
        "remediation": (
            "Hapus file/endpoint sensitif dari akar web, batasi akses, dan rotasi kredensial "
            "yang mungkin sudah bocor."
        ),
        "references": [],
    },
    "hardcoded secret": {
        "cwe": "CWE-798",
        "owasp": "A07:2021 Identification and Authentication Failures",
        "owasp_api": "API2:2023 Broken Authentication",
        "asvs": "V2.10.4",
        "cvss_score": 8.6,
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
        "owasp_api": "",
        "asvs": "V14.2.1",
        "cvss_score": 7.5,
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
    ("dom sink", ("dom sink", "dangerouslysetinnerhtml", "dynamic evaluation")),
    ("cross-site scripting", ("cross-site scripting", "xss")),
    ("path traversal", ("path traversal", "lfi", "local file inclusion")),
    ("ssrf", ("ssrf", "server-side request forgery")),
    ("xxe", ("xxe", "xml external entity")),
    ("bola", ("bola", "idor", "object level authorization")),
    ("bfla", ("bfla", "function level authorization", "write method without authorization")),
    ("jwks private key", ("jwks", "private or symmetric key material")),
    ("oauth oidc", ("oauth", "oidc", "pkce", "implicit flow", "ropc")),
    ("jwt hygiene", ("jwt", "json web token")),
    ("session fixation", ("session fixation", "session id not rotated")),
    ("session replay", ("session expiration", "session replay", "token replay", "post-logout")),
    ("websocket origin", ("websocket origin", "cswsh", "cross-site websocket", "unauthenticated websocket")),
    ("excessive data exposure", ("excessive data exposure", "bopla", "sensitive api property", "object property level")),
    ("broken access control", ("broken access control", "access control")),
    ("open redirect", ("open redirect",)),
    ("csrf", ("csrf", "anti-csrf", "cross-site request forgery")),
    ("host header", ("host header", "x-forwarded-host")),
    ("cache control", ("cache-control", "cacheable sensitive", "missing cache-control")),
    ("cors", ("cors",)),
    ("clickjacking", ("clickjacking",)),
    ("http methods", ("http method", "trace method")),
    ("dangling cname", ("dangling cname", "subdomain takeover")),
    ("dns email", ("spf", "dmarc", "caa record", "dns security", "email security", "nameserver")),
    ("tls certificate", ("certificate", "sertifikat", "tls cert", "expired cert", "self-signed")),
    ("tls protocol", ("tls ", "ssl ", "weak cipher", "deprecated protocol", "unencrypted http")),
    ("weak security headers", ("weak security header", "weak csp", "weak hsts", "permissive csp")),
    ("hardcoded secret", ("hardcoded secret",)),
    ("sourcemap", ("sourcemap", "source map")),
    ("graphql", ("graphql", "graphiql")),
    ("api schema", ("openapi", "swagger", "api schema")),
    ("directory listing", ("directory listing", "directory index")),
    ("security headers", ("security header", "recommended security headers")),
    ("cookie", ("cookie",)),
    ("cve", ("cve", "advisory", "known vuln")),
    ("exposure", ("exposure", "leak", "exposed", "disclosure", "public", "open ",
                  ".env", ".git", "backup", "actuator", "registry", "introspection", "tfstate", "kubeconfig")),
]

_SEV_DEFAULT_CVSS = {"CRITICAL": 9.5, "HIGH": 7.8, "MEDIUM": 5.3, "LOW": 3.1, "INFO": 0.0}


def classify(title: str, module: str = "", detail: str = "") -> str:
    """Return the KB key best matching a finding, or '' if none."""
    hay = f"{title} {module} {detail}".lower()
    for key, needles in _MATCH_ORDER:
        if any(n in hay for n in needles):
            return key
    return ""


def enrich_finding(finding: dict) -> dict:
    """Attach OWASP Top 10, OWASP API, ASVS, CWE, CVSS baseline & remediation to a finding."""
    key = classify(finding.get("title", ""), finding.get("module", ""), finding.get("detail", ""))
    kb = KB.get(key)
    sev = str(finding.get("severity", "INFO")).upper()
    if kb:
        if not finding.get("cwe"):
            finding["cwe"] = kb["cwe"]
        if not finding.get("owasp"):
            finding["owasp"] = kb["owasp"]
        if not finding.get("owasp_api"):
            finding["owasp_api"] = kb.get("owasp_api", "")
        if not finding.get("asvs"):
            finding["asvs"] = kb.get("asvs", "")
        if not finding.get("cvss_score"):
            finding["cvss_score"] = kb.get("cvss_score", _SEV_DEFAULT_CVSS.get(sev, 0.0))
        if not finding.get("remediation"):
            finding["remediation"] = kb["remediation"]
        if not finding.get("references"):
            finding["references"] = list(kb["references"])
    else:
        finding.setdefault("cwe", "")
        finding.setdefault("owasp", "")
        finding.setdefault("owasp_api", "")
        finding.setdefault("asvs", "")
        finding.setdefault("cvss_score", _SEV_DEFAULT_CVSS.get(sev, 0.0))
        finding.setdefault("remediation", "")
        finding.setdefault("references", [])
    finding.setdefault("confidence", "likely")
    return finding
