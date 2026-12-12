"""
PENTRIX AI - Standards mapping + developer-ready fixes.

Maps each check_id to OWASP Top 10 (2021), MITRE ATT&CK, SOC 2 / ISO 27001
control references, and concrete fix snippets (nginx, Apache, Express, Django/Flask).
"""
from __future__ import annotations

from typing import Any, Dict

# check_id → standards + ready fix
_MAP: Dict[str, Dict[str, Any]] = {
    "hdr.csp": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1185",
        "attack_name": "Browser Session Hijacking (mitigated by CSP)",
        "soc2": "CC6.1 – Logical access security",
        "iso27001": "A.8.9 – Configuration management",
        "ready_fix": {
            "summary": "Send a Content-Security-Policy that restricts script sources.",
            "snippets": {
                "nginx": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self';\" always;",
                "apache": "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'; object-src 'none'\"",
                "express": "app.use((req,res,next)=>{res.setHeader('Content-Security-Policy',\"default-src 'self'; script-src 'self'\");next();});",
                "django": "SECURE_CONTENT_TYPE_NOSNIFF = True  # plus django-csp: CSP_DEFAULT_SRC=(\"'self'\",)",
                "flask": "@app.after_request\ndef _csp(r):\n    r.headers['Content-Security-Policy']=\"default-src 'self'; script-src 'self'\"\n    return r",
            },
        },
    },
    "hdr.hsts": {
        "owasp": "A02:2021 – Cryptographic Failures",
        "attack": "T1557",
        "attack_name": "Adversary-in-the-Middle",
        "soc2": "CC6.7 – Transmission encryption",
        "iso27001": "A.8.24 – Use of cryptography",
        "ready_fix": {
            "summary": "Enforce HTTPS with HSTS.",
            "snippets": {
                "nginx": "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;",
                "apache": "Header always set Strict-Transport-Security \"max-age=31536000; includeSubDomains\"",
                "express": "app.use(require('helmet')());  // enables HSTS by default",
                "django": "SECURE_HSTS_SECONDS = 31536000\nSECURE_HSTS_INCLUDE_SUBDOMAINS = True",
                "flask": "from flask_talisman import Talisman\nTalisman(app, force_https=True)",
            },
        },
    },
    "hdr.xfo": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1185",
        "attack_name": "Browser Session Hijacking (clickjacking)",
        "soc2": "CC6.1",
        "iso27001": "A.8.9",
        "ready_fix": {
            "summary": "Prevent framing with X-Frame-Options or CSP frame-ancestors.",
            "snippets": {
                "nginx": "add_header X-Frame-Options \"DENY\" always;",
                "apache": "Header always set X-Frame-Options \"DENY\"",
                "express": "res.setHeader('X-Frame-Options','DENY');",
                "django": "X_FRAME_OPTIONS = 'DENY'",
                "flask": "r.headers['X-Frame-Options']='DENY'",
            },
        },
    },
    "hdr.xcto": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1059.007",
        "attack_name": "JavaScript (MIME sniffing → XSS)",
        "soc2": "CC6.1",
        "iso27001": "A.8.9",
        "ready_fix": {
            "summary": "Disable MIME sniffing.",
            "snippets": {
                "nginx": "add_header X-Content-Type-Options \"nosniff\" always;",
                "apache": "Header always set X-Content-Type-Options \"nosniff\"",
                "express": "res.setHeader('X-Content-Type-Options','nosniff');",
                "django": "SECURE_CONTENT_TYPE_NOSNIFF = True",
                "flask": "r.headers['X-Content-Type-Options']='nosniff'",
            },
        },
    },
    "hdr.referrer": {
        "owasp": "A01:2021 – Broken Access Control",
        "attack": "T1592",
        "attack_name": "Gather Victim Host Information",
        "soc2": "CC6.1",
        "iso27001": "A.8.12 – Data leakage prevention",
        "ready_fix": {
            "summary": "Limit Referer leakage.",
            "snippets": {
                "nginx": "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
                "apache": "Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
                "express": "res.setHeader('Referrer-Policy','strict-origin-when-cross-origin');",
                "django": "SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'",
                "flask": "r.headers['Referrer-Policy']='strict-origin-when-cross-origin'",
            },
        },
    },
    "hdr.permissions": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1185",
        "attack_name": "Browser feature abuse",
        "soc2": "CC6.1",
        "iso27001": "A.8.9",
        "ready_fix": {
            "summary": "Disable unused browser features.",
            "snippets": {
                "nginx": "add_header Permissions-Policy \"geolocation=(), microphone=(), camera=()\" always;",
                "apache": "Header always set Permissions-Policy \"geolocation=(), microphone=(), camera=()\"",
                "express": "res.setHeader('Permissions-Policy','geolocation=(), microphone=(), camera=()');",
                "django": "# middleware or CSP companion",
                "flask": "r.headers['Permissions-Policy']='geolocation=(), microphone=(), camera=()'",
            },
        },
    },
    "disc.server": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1592.004",
        "attack_name": "Client Configurations",
        "soc2": "CC6.1",
        "iso27001": "A.8.9",
        "ready_fix": {
            "summary": "Suppress or genericize the Server banner.",
            "snippets": {
                "nginx": "server_tokens off;",
                "apache": "ServerTokens Prod\nServerSignature Off",
                "express": "app.disable('x-powered-by');",
                "django": "# Configure reverse proxy to strip Server",
                "flask": "# Strip via reverse proxy",
            },
        },
    },
    "disc.powered_by": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1592.004",
        "attack_name": "Client Configurations",
        "soc2": "CC6.1",
        "iso27001": "A.8.9",
        "ready_fix": {
            "summary": "Remove X-Powered-By.",
            "snippets": {
                "nginx": "proxy_hide_header X-Powered-By;",
                "apache": "Header unset X-Powered-By",
                "express": "app.disable('x-powered-by');",
                "django": "# Not applicable (Django does not send it by default)",
                "flask": "# Avoid custom X-Powered-By headers",
            },
        },
    },
    "cookie.secure": {
        "owasp": "A02:2021 – Cryptographic Failures",
        "attack": "T1539",
        "attack_name": "Steal Web Session Cookie",
        "soc2": "CC6.1",
        "iso27001": "A.8.24",
        "ready_fix": {
            "summary": "Set the Secure flag on cookies.",
            "snippets": {
                "nginx": "# Prefer application-level cookie flags",
                "apache": "# Prefer application-level cookie flags",
                "express": "res.cookie('sid', value, { secure: true, httpOnly: true, sameSite: 'lax' });",
                "django": "SESSION_COOKIE_SECURE = True\nCSRF_COOKIE_SECURE = True",
                "flask": "app.config.update(SESSION_COOKIE_SECURE=True)",
            },
        },
    },
    "cookie.httponly": {
        "owasp": "A03:2021 – Injection",
        "attack": "T1539",
        "attack_name": "Steal Web Session Cookie",
        "soc2": "CC6.1",
        "iso27001": "A.8.3 – Information access restriction",
        "ready_fix": {
            "summary": "Set the HttpOnly flag on session cookies.",
            "snippets": {
                "express": "res.cookie('sid', value, { httpOnly: true, secure: true });",
                "django": "SESSION_COOKIE_HTTPONLY = True",
                "flask": "app.config.update(SESSION_COOKIE_HTTPONLY=True)",
                "nginx": "# Application must set HttpOnly",
                "apache": "# Application must set HttpOnly",
            },
        },
    },
    "transport.http": {
        "owasp": "A02:2021 – Cryptographic Failures",
        "attack": "T1557",
        "attack_name": "Adversary-in-the-Middle",
        "soc2": "CC6.7",
        "iso27001": "A.8.24",
        "ready_fix": {
            "summary": "Redirect HTTP to HTTPS and enable HSTS.",
            "snippets": {
                "nginx": "return 301 https://$host$request_uri;",
                "apache": "RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [L,R=301]",
                "express": "app.use((req,res,next)=>req.secure?next():res.redirect(301,'https://'+req.headers.host+req.url));",
                "django": "SECURE_SSL_REDIRECT = True",
                "flask": "Talisman(app, force_https=True)",
            },
        },
    },
    "cors.credentials": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "soc2": "CC6.1",
        "iso27001": "A.8.9",
        "ready_fix": {
            "summary": "Never reflect arbitrary Origins with Access-Control-Allow-Credentials: true.",
            "snippets": {
                "express": "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));",
                "django": "CORS_ALLOWED_ORIGINS = ['https://app.example.com']\nCORS_ALLOW_CREDENTIALS = True",
                "flask": "CORS(app, origins=['https://app.example.com'], supports_credentials=True)",
                "nginx": "# Prefer application CORS; avoid add_header Access-Control-Allow-Origin $http_origin;",
                "apache": "# Prefer application CORS",
            },
        },
    },
    "cors.wildcard": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "soc2": "CC6.1",
        "iso27001": "A.8.9",
        "ready_fix": {
            "summary": "Replace Access-Control-Allow-Origin: * with an explicit allow-list.",
            "snippets": {
                "express": "app.use(cors({ origin: ['https://app.example.com'] }));",
                "django": "CORS_ALLOWED_ORIGINS = ['https://app.example.com']",
                "flask": "CORS(app, origins=['https://app.example.com'])",
                "nginx": "add_header Access-Control-Allow-Origin \"https://app.example.com\" always;",
                "apache": "Header always set Access-Control-Allow-Origin \"https://app.example.com\"",
            },
        },
    },
    "xss.reflected": {
        "owasp": "A03:2021 – Injection",
        "attack": "T1059.007",
        "attack_name": "JavaScript",
        "soc2": "CC6.1",
        "iso27001": "A.8.28 – Secure coding",
        "ready_fix": {
            "summary": "Context-aware output encoding + strict CSP.",
            "snippets": {
                "express": "// Use a templating engine with auto-escaping (e.g. pug/ejs with escape)\nres.setHeader('Content-Security-Policy',\"default-src 'self'; script-src 'self'\");",
                "django": "# Templates auto-escape by default — never mark untrusted input |safe\n# Enable CSP via django-csp",
                "flask": "# Jinja2 autoescapes by default — avoid |safe on user input",
                "nginx": "add_header Content-Security-Policy \"default-src 'self'; script-src 'self'\" always;",
                "apache": "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'\"",
            },
        },
    },
    "sqli.error": {
        "owasp": "A03:2021 – Injection",
        "attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "soc2": "CC6.1",
        "iso27001": "A.8.28 – Secure coding",
        "ready_fix": {
            "summary": "Use parameterised queries / ORM; never concatenate SQL; hide DB errors.",
            "snippets": {
                "express": "// bad: `SELECT * FROM u WHERE id=${req.query.id}`\n// good: db.query('SELECT * FROM u WHERE id=?', [req.query.id])",
                "django": "User.objects.filter(id=request.GET['id'])  # ORM — never raw % formatting",
                "flask": "db.session.execute(text('SELECT * FROM u WHERE id=:id'), {'id': request.args['id']})",
                "nginx": "# Hide upstream error bodies from clients",
                "apache": "php_flag display_errors Off",
            },
        },
    },
    "exposure.env": {
        "owasp": "A01:2021 – Broken Access Control",
        "attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "soc2": "CC6.1",
        "iso27001": "A.8.3",
        "ready_fix": {
            "summary": "Remove secrets from the web root; block dotfiles at the server.",
            "snippets": {
                "nginx": "location ~ /\\.env { deny all; return 404; }",
                "apache": "<FilesMatch \"^\\.env\">\n  Require all denied\n</FilesMatch>",
                "express": "// Do not serve process.cwd() files; keep .env outside public/",
                "django": "# Keep .env outside STATIC/MEDIA roots",
                "flask": "# Keep secrets outside static folder",
            },
        },
    },
    "exposure.git": {
        "owasp": "A01:2021 – Broken Access Control",
        "attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "soc2": "CC6.1",
        "iso27001": "A.8.3",
        "ready_fix": {
            "summary": "Block access to .git and VCS metadata.",
            "snippets": {
                "nginx": "location ~ /\\.git { deny all; return 404; }",
                "apache": "RedirectMatch 404 /\\.git",
                "express": "app.use((req,res,next)=>/^\\/\\.git/i.test(req.path)?res.sendStatus(404):next());",
                "django": "# Serve only through collectstatic; never expose the repo root",
                "flask": "# Do not mount the project root as static",
            },
        },
    },
    "exposure.sql": {
        "owasp": "A01:2021 – Broken Access Control",
        "attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "soc2": "CC6.1",
        "iso27001": "A.8.3",
        "ready_fix": {
            "summary": "Remove database dumps from the public web root.",
            "snippets": {
                "nginx": "location ~* \\.(sql|bak|dump)$ { deny all; return 404; }",
                "apache": "<FilesMatch \"\\.(sql|bak|dump)$\">\n  Require all denied\n</FilesMatch>",
                "express": "// Keep backups outside public/",
                "django": "# Keep dumps outside MEDIA_ROOT",
                "flask": "# Keep dumps outside static/",
            },
        },
    },
    "exposure.phpinfo": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1592",
        "attack_name": "Gather Victim Host Information",
        "soc2": "CC6.1",
        "iso27001": "A.8.9",
        "ready_fix": {
            "summary": "Remove phpinfo and debug endpoints from production.",
            "snippets": {
                "nginx": "location = /phpinfo.php { deny all; return 404; }",
                "apache": "RedirectMatch 404 phpinfo\\.php",
                "express": "// Disable debug routes in production",
                "django": "DEBUG = False",
                "flask": "app.config['DEBUG'] = False",
            },
        },
    },
    "exposure.api_docs": {
        "owasp": "A05:2021 – Security Misconfiguration",
        "attack": "T1592",
        "attack_name": "Gather Victim Host Information",
        "soc2": "CC6.1",
        "iso27001": "A.8.9",
        "ready_fix": {
            "summary": "Restrict Swagger/OpenAPI docs to internal networks or auth.",
            "snippets": {
                "nginx": "location /swagger { allow 10.0.0.0/8; deny all; }",
                "apache": "# Require auth for /swagger",
                "express": "if (process.env.NODE_ENV==='production') { /* do not mount swagger */ }",
                "django": "# Disable spectacular/swagger in production settings",
                "flask": "# Do not register flasgger in production",
            },
        },
    },
    "exposure.admin_login": {
        "owasp": "A01:2021 – Broken Access Control",
        "attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "soc2": "CC6.1",
        "iso27001": "A.8.3",
        "ready_fix": {
            "summary": "Protect admin surfaces with SSO/MFA and IP allow-lists.",
            "snippets": {
                "nginx": "location /admin/ { allow 10.0.0.0/8; deny all; }",
                "apache": "# Require auth + MFA for /admin",
                "express": "// Mount admin behind auth middleware + MFA",
                "django": "# django-otp / MFA on admin; consider Admin site IP restriction",
                "flask": "# Protect admin blueprints with strong auth",
            },
        },
    },
    "exposure.generic": {
        "owasp": "A01:2021 – Broken Access Control",
        "attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "soc2": "CC6.1",
        "iso27001": "A.8.3",
        "ready_fix": {
            "summary": "Review publicly reachable paths; remove or authenticate them.",
            "snippets": {
                "nginx": "location /debug/ { deny all; return 404; }",
                "apache": "RedirectMatch 404 ^/debug/",
                "express": "// Do not expose debug/test routes in production",
                "django": "DEBUG = False",
                "flask": "app.config['DEBUG'] = False",
            },
        },
    },
    "exposure.public_file": {
        "owasp": "A01:2021 – Broken Access Control",
        "attack": "T1190",
        "attack_name": "Exploit Public-Facing Application",
        "soc2": "CC6.1",
        "iso27001": "A.8.3",
        "ready_fix": {
            "summary": "Remove sensitive public files from the web root.",
            "snippets": {
                "nginx": "location ~* \\.(bak|old|orig)$ { deny all; }",
                "apache": "<FilesMatch \"\\.(bak|old|orig)$\">Require all denied</FilesMatch>",
                "express": "// Keep artefacts outside public/",
                "django": "# Keep artefacts outside MEDIA_ROOT",
                "flask": "# Keep artefacts outside static/",
            },
        },
    },
}

_DEFAULT = {
    "owasp": "A05:2021 – Security Misconfiguration",
    "attack": "T1190",
    "attack_name": "Exploit Public-Facing Application",
    "soc2": "CC6.1 – Logical access security",
    "iso27001": "A.8.9 – Configuration management",
    "ready_fix": {
        "summary": "Review configuration and apply least-privilege hardening.",
        "snippets": {
            "nginx": "# Review server config and remove unnecessary exposure",
            "apache": "# Review server config and remove unnecessary exposure",
            "express": "// Apply helmet() and least-privilege routing",
            "django": "# DEBUG=False; review MIDDLEWARE and ALLOWED_HOSTS",
            "flask": "# DEBUG=False; review exposed routes",
        },
    },
}


def for_check(check_id: str) -> Dict[str, Any]:
    base = _MAP.get(check_id) or _DEFAULT
    return {
        "owasp_top10": base["owasp"],
        "mitre_attack": base["attack"],
        "mitre_attack_name": base.get("attack_name", ""),
        "soc2": base["soc2"],
        "iso27001": base["iso27001"],
        "ready_fix": base["ready_fix"],
    }
