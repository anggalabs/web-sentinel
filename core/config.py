"""
Global configurations and constants for Web-Sentinel.
"""

import os

DEFAULT_TIMEOUT = 5.0
DEFAULT_THREADS = 15
DEFAULT_DELAY = 0.0
VERSION = "5.2.0"
DEFAULT_USER_AGENT = f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 WebSentinel/{VERSION}"

# WAF detection signatures (checked against lowercase headers and response body markers)
WAF_SIGNATURES = {
    "Cloudflare": {"headers": ["cf-ray", "cf-cache-status"], "values": ["cloudflare", "__cf_bm"]},
    "AWS WAF / CloudFront": {"headers": ["x-amzn-waf-action", "x-amz-cf-id"], "values": ["awselb", "cloudfront"]},
    "Akamai": {"headers": ["x-akamai-transformed", "akamai-grn"], "values": ["akamai"]},
    "Imperva / Incapsula": {"headers": ["x-iinfo", "x-cdn"], "values": ["incap_ses", "visid_incap", "incapsula"]},
    "Sucuri CloudProxy": {"headers": ["x-sucuri-id", "x-sucuri-cache"], "values": ["sucuri"]},
    "F5 BIG-IP ASM": {"headers": ["x-wa-info"], "values": ["bigipserver", "the requested url was rejected"]},
    "ModSecurity": {"headers": [], "values": ["mod_security", "modsecurity", "not acceptable!"]},
}

# Common ports for web applications and critical services
TOP_WEB_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle DB",
    3000: "Node/React Dev",
    3306: "MySQL",
    3389: "RDP",
    5000: "Flask/Dev",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt (Django/Dev)",
    8080: "HTTP-Proxy / Tomcat",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt / Jupyter",
    9000: "PHP-FPM / SonarQube",
    9200: "Elasticsearch",
    27017: "MongoDB"
}

# High-signal subdomains for active brute-force
BUILTIN_SUBDOMAINS = [
    "www", "api", "api-v1", "api-v2", "api-dev", "api-staging", "dev", "dev-api",
    "staging", "stg", "stage", "uat", "qa", "test", "testing", "sandbox", "beta",
    "alpha", "preview", "demo", "admin", "adm", "panel", "portal", "dashboard",
    "app", "web", "mobile", "m", "auth", "sso", "oauth", "login", "accounts",
    "id", "identity", "cdn", "static", "assets", "media", "files", "upload",
    "uploads", "storage", "s3", "bucket", "vpn", "remote", "corp", "intranet",
    "internal", "extranet", "partner", "partners", "b2b", "vendor", "monitor",
    "monitoring", "metrics", "prometheus", "status", "health", "git", "gitlab",
    "gitea", "github", "bitbucket", "jenkins", "ci", "cd", "build", "sonar",
    "jira", "confluence", "wiki", "docs", "swagger", "graphql", "cloud", "k8s",
    "kube", "docker", "registry", "harbor", "vault", "consul", "db", "mysql",
    "postgres", "redis", "elastic", "grafana", "kibana", "sentry", "mail",
    "webmail", "smtp", "imap", "pay", "billing", "checkout", "shop", "store",
    "support", "help", "crm", "erp", "cms", "wp", "blog",
]

# High-value sensitive files, configs, APIs, debug & VCS paths for fuzzing
BUILTIN_SENSITIVE_PATHS = [
    # Environment, Secrets & Cloud Configs
    "/.env", "/.env.bak", "/.env.old", "/.env.save", "/.env.example",
    "/.env.local", "/.env.dev", "/.env.prod", "/.env.production", "/.env.staging",
    "/.aws/credentials", "/.aws/config", "/kubeconfig", "/.kube/config",
    "/terraform.tfstate", "/terraform.tfstate.backup", "/.npmrc", "/.pypirc",
    "/.dockercfg", "/.docker/config.json",
    # VCS & Source Leaks
    "/.git/HEAD", "/.git/config", "/.git/index", "/.git/logs/HEAD",
    "/.gitignore", "/.svn/entries", "/.svn/wc.db", "/.hg/requires", "/.DS_Store",
    # App Configs & Manifests
    "/config.json", "/config.yaml", "/config.yml", "/config.php",
    "/configuration.php", "/settings.py", "/settings.json", "/local_settings.py",
    "/application.properties", "/application.yml", "/appsettings.json",
    "/web.config", "/wp-config.php", "/wp-config.php.bak", "/wp-config.php~",
    "/package.json", "/composer.json", "/Gemfile", "/Dockerfile", "/docker-compose.yml",
    # Backups & Dumps
    "/backup.zip", "/backup.tar.gz", "/backup.sql", "/dump.sql", "/db.sql",
    "/database.sql", "/data.sql", "/site.zip", "/www.zip", "/archive.zip",
    # Diagnostics, Debug & Admin Consoles
    "/phpinfo.php", "/info.php", "/test.php", "/server-status", "/server-info",
    "/debug/vars", "/debug/pprof/", "/trace.axd", "/elmah.axd",
    "/actuator", "/actuator/env", "/actuator/heapdump", "/actuator/mappings",
    "/actuator/beans", "/actuator/configprops", "/jolokia", "/metrics", "/health",
    "/storage/logs/laravel.log", "/wp-content/debug.log",
    # Informational & Crawlers
    "/robots.txt", "/sitemap.xml", "/.well-known/security.txt",
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    # API Documentation & Schema
    "/swagger.json", "/swagger.yaml", "/swagger-ui.html", "/swagger-resources",
    "/v2/api-docs", "/v3/api-docs", "/openapi.json", "/openapi.yaml",
    "/docs", "/redoc", "/graphql", "/graphiql",
    # Administration
    "/admin", "/admin/", "/administrator/", "/wp-admin/", "/login",
    "/cpanel", "/phpmyadmin/", "/adminer.php", "/jenkins/", "/grafana/",
]

def load_wordlist_file(filepath: str) -> list:
    """Load wordlist lines from custom file path"""
    if not filepath or not os.path.exists(filepath):
        return []
    lines = []
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                lines.append(line)
    return lines
