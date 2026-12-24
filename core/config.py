"""
Global configurations and constants for Web-Sentinel.
"""

import os

DEFAULT_TIMEOUT = 5.0
DEFAULT_THREADS = 15
DEFAULT_DELAY = 0.0
VERSION = "5.10.0"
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

WORDLIST_PROFILES = {
    "quick": {
        "name": "Quick High-Signal Sweep",
        "description": "Top ~26 highest-value sensitive exposures for rapid recon & CI gates.",
        "paths": [
            "/.env", "/.env.production", "/.git/HEAD", "/.git/config", "/.aws/credentials",
            "/kubeconfig", "/terraform.tfstate", "/backup.sql", "/backup.zip", "/dump.sql",
            "/swagger.json", "/openapi.json", "/openapi.yaml", "/graphql", "/graphiql",
            "/actuator/env", "/actuator/heapdump", "/actuator/metrics", "/debug/pprof/",
            "/phpinfo.php", "/server-status", "/wp-config.php.bak", "/appsettings.json",
            "/metrics", "/robots.txt", "/admin",
        ],
    },
    "api": {
        "name": "API, OpenAPI, GraphQL & Actuator",
        "description": "REST docs, Swagger/OpenAPI JSON+YAML, GraphQL consoles, health & Actuator routes.",
        "paths": [
            "/openapi.json", "/openapi.yaml", "/openapi.yml", "/swagger.json", "/swagger.yaml",
            "/swagger-ui.html", "/swagger-resources", "/v2/api-docs", "/v3/api-docs",
            "/docs", "/redoc", "/api", "/api/v1", "/api/v2", "/api/v3", "/api/docs",
            "/api/openapi.json", "/api/swagger.json", "/api/health", "/api/status", "/api/metrics",
            "/graphql", "/api/graphql", "/v1/graphql", "/graphiql", "/playground",
            "/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings",
            "/actuator/beans", "/actuator/metrics", "/actuator/configprops", "/actuator/loggers",
            "/.well-known/openid-configuration", "/.well-known/jwks.json", "/healthz", "/readyz",
        ],
    },
    "cloud": {
        "name": "Cloud, Containers & DevOps",
        "description": "AWS/K8s/Docker/Terraform credentials, CI/CD pipelines, registries & telemetry.",
        "paths": [
            "/.aws/credentials", "/.aws/config", "/kubeconfig", "/.kube/config",
            "/terraform.tfstate", "/terraform.tfstate.backup", "/Dockerfile",
            "/docker-compose.yml", "/docker-compose.yaml", "/.docker/config.json", "/.dockercfg",
            "/.npmrc", "/.pypirc", "/.gitlab-ci.yml", "/.travis.yml", "/Jenkinsfile",
            "/ansible.cfg", "/values.yaml", "/helm/values.yaml", "/v2/_catalog",
            "/_cat/indices", "/v1/agent/self", "/metrics", "/grafana/", "/kibana/",
            "/jenkins/", "/prometheus/", "/.env",
        ],
    },
    "backup": {
        "name": "Backups, VCS & App Configs",
        "description": "Leaked .env variants, .git/.svn, SQL/ZIP archives & framework configs.",
        "paths": [
            "/.env", "/.env.bak", "/.env.old", "/.env.save", "/.env.local",
            "/.env.dev", "/.env.prod", "/.env.production", "/.env.staging",
            "/.git/HEAD", "/.git/config", "/.git/index", "/.git/logs/HEAD",
            "/.svn/entries", "/.svn/wc.db", "/.hg/requires", "/.DS_Store",
            "/backup.zip", "/backup.tar.gz", "/backup.sql", "/dump.sql", "/db.sql",
            "/database.sql", "/data.sql", "/site.zip", "/www.zip", "/archive.zip",
            "/wp-config.php.bak", "/wp-config.php~", "/config.json", "/config.yaml",
            "/config.yml", "/appsettings.json", "/application.yml", "/application.properties",
            "/web.config", "/package.json", "/composer.json",
        ],
    },
    "full": {
        "name": "Full Built-In Catalog",
        "description": "Complete built-in sensitive paths combined with all curated profiles.",
        "paths": [],  # computed dynamically as union of BUILTIN_SENSITIVE_PATHS + all profiles
    },
}

_TECH_BONUS_PATHS = {
    "wordpress": ["/wp-config.php.bak", "/wp-content/debug.log", "/xmlrpc.php", "/wp-json/wp/v2/users"],
    "laravel": ["/storage/logs/laravel.log", "/.env", "/telescope"],
    "spring": ["/actuator/env", "/actuator/heapdump", "/actuator/mappings", "/actuator/configprops", "/actuator/metrics"],
    "django": ["/admin/", "/static/admin/", "/__debug__/"],
    "php": ["/phpinfo.php", "/info.php", "/composer.json", "/phpmyadmin/", "/adminer.php"],
    "node": ["/package.json", "/.npmrc", "/graphql", "/openapi.json"],
}


def list_wordlist_profiles() -> list:
    """Return curated wordlist profiles with live path counts."""
    full_union = list(dict.fromkeys(
        list(BUILTIN_SENSITIVE_PATHS)
        + [p for k, v in WORDLIST_PROFILES.items() if k != "full" for p in v["paths"]]
    ))
    out = []
    for pid, spec in WORDLIST_PROFILES.items():
        paths = full_union if pid == "full" else spec["paths"]
        out.append({
            "id": pid,
            "name": spec["name"],
            "description": spec["description"],
            "count": len(paths),
        })
    return out


def get_wordlist_profile(profile_name: str, detected_tech: list = None) -> list:
    """Return deduplicated paths for a curated wordlist profile with optional tech-adaptive boosts."""
    key = str(profile_name or "").strip().lower()
    if key not in WORDLIST_PROFILES:
        valid = ", ".join(WORDLIST_PROFILES.keys())
        raise ValueError(f"Wordlist profile tidak dikenal: '{profile_name}'. Pilihan: {valid}")
    if key == "full":
        paths = list(dict.fromkeys(
            list(BUILTIN_SENSITIVE_PATHS)
            + [p for k, v in WORDLIST_PROFILES.items() if k != "full" for p in v["paths"]]
        ))
    else:
        paths = list(WORDLIST_PROFILES[key]["paths"])

    if detected_tech:
        blob = " ".join(str(t).lower() for t in detected_tech)
        seen = set(paths)
        for tech_tok, bonus in _TECH_BONUS_PATHS.items():
            if tech_tok in blob:
                for bp in bonus:
                    if bp not in seen:
                        seen.add(bp)
                        paths.append(bp)
    return paths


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
