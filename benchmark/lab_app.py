"""
PENTRIX AI benchmark lab - a tiny, intentionally vulnerable web app with a KNOWN answer key.

Two profiles share the same pages, so one scan of each gives both halves of the score:
  vulnerable : every seeded weakness in ground_truth.json is present      -> measures recall (what we catch)
  hardened   : the same pages with every weakness fixed, plus decoys that  -> measures false positives
               look suspicious but are safe (encoded reflection, the word   (anything reported here is wrong)
               "SQL" in normal text, a .env path that returns a 404 page)

Run it ONLY on 127.0.0.1. It is deliberately insecure.
    python benchmark/lab_app.py --profile vulnerable --port 8088
    python benchmark/lab_app.py --profile hardened   --port 8089
Standard library only.
"""
from __future__ import annotations

import argparse
import html
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PAGE = """<!doctype html><html><head><title>Northwind Outfitters</title></head><body>
<h1>Northwind Outfitters</h1>
<p>Outdoor gear for every season. Our SQL-backed catalogue is updated nightly.</p>
<ul>
  <li><a href="/product?id=1">Trail backpack</a></li>
  <li><a href="/product?id=2">Rain shell</a></li>
  <li><a href="/search?q=boots">Search: boots</a></li>
</ul>
<form action="/search"><input name="q"><button>Search</button></form>
{extra}
</body></html>"""

NOT_FOUND = "<!doctype html><html><head><title>Not found</title></head><body><h1>404</h1><p>Page not found.</p></body></html>"

PRODUCTS = {"1": "Trail backpack - 38 L, 1.1 kg", "2": "Rain shell - 3-layer, taped seams"}

SECURE_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), geolocation=(), microphone=()",
}


def make_handler(profile: str):
    vuln = profile == "vulnerable"

    class Lab(BaseHTTPRequestHandler):
        server_version = "Apache/2.4.29 (Ubuntu)" if vuln else "web"
        sys_version = ""

        def log_message(self, *a):  # quiet
            pass

        def version_string(self):
            return self.server_version if vuln else ""

        def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8", extra=None):
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            if vuln:
                self.send_header("X-Powered-By", "PHP/7.2.24")
                origin = self.headers.get("Origin")
                if origin:  # reflects any origin and allows credentials
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
            else:
                for k, v in SECURE_HEADERS.items():
                    self.send_header(k, v)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
            path = u.path

            if path == "/":
                cookie = ("session=4f2a9c1e7b; Path=/" if vuln else "session=4f2a9c1e7b; Path=/; HttpOnly; SameSite=Lax")
                return self._send(200, PAGE.format(extra=""), extra={"Set-Cookie": cookie})

            if path == "/search":
                term = q.get("q") or q.get("search") or q.get("query") or ""
                shown = term if vuln else html.escape(term)
                return self._send(200, PAGE.format(extra=f"<p>Results for: {shown}</p><p>0 items.</p>"))

            if path == "/product":
                pid = q.get("id", "1")
                if pid in PRODUCTS:
                    return self._send(200, PAGE.format(extra=f"<p>{PRODUCTS[pid]}</p>"))
                if vuln and any(c in pid for c in "'\""):
                    err = ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL "
                           f"server version for the right syntax to use near '{html.escape(pid)}' at line 1")
                    return self._send(500, f"<html><body><b>Warning</b>: {err}</body></html>")
                return self._send(404, NOT_FOUND)

            if vuln:
                if path == "/.env":
                    return self._send(200, "APP_ENV=production\nDB_PASSWORD=Northwind2024!\nSTRIPE_SECRET=sk_live_redacted_example\n",
                                      ctype="text/plain")
                if path == "/.git/HEAD":
                    return self._send(200, "ref: refs/heads/main\n", ctype="text/plain")
                if path == "/backup.sql":
                    return self._send(200, "-- dump\nCREATE TABLE users (id INT, email TEXT, pw_hash TEXT);\n"
                                           "INSERT INTO users VALUES (1,'admin@northwind.test','$2y$10$abc');\n",
                                      ctype="text/plain")
                if path == "/phpinfo.php":
                    return self._send(200, "<html><body><h1>PHP Version 7.2.24</h1><p>phpinfo()</p></body></html>")
                if path == "/openapi.json":
                    return self._send(200, json.dumps({"openapi": "3.0.0", "info": {"title": "Northwind API"},
                                                       "paths": {"/api/orders": {}, "/api/admin/users": {}}}),
                                      ctype="application/json")
            else:
                # Decoys: paths that answer 200 but expose nothing. A good scanner stays quiet here.
                if path in ("/.env", "/config.php", "/debug/"):
                    # misconfigured "friendly" error page served with status 200
                    return self._send(200, NOT_FOUND.replace("<h1>404</h1>", "<h1>Oops</h1>") + " " * 40)
                if path == "/api/":
                    return self._send(200, json.dumps({"status": "ok"}), ctype="application/json")
            return self._send(404, NOT_FOUND)

    return Lab


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", choices=("vulnerable", "hardened"), default="vulnerable")
    ap.add_argument("--port", type=int, default=8088)
    a = ap.parse_args()
    srv = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(a.profile))
    print(f"PENTRIX lab ({a.profile}) on http://127.0.0.1:{a.port}/  - deliberately insecure, loopback only")
    srv.serve_forever()


if __name__ == "__main__":
    main()
