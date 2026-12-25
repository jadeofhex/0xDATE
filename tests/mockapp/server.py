"""Mock HTTP server for 0xDATE integration tests (stdlib only).

Run standalone:  python -m tests.mockapp.server [port]
Used by tests:   MockApp fixture in tests/conftest.py
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import urlsplit, parse_qs

INDEX_HTML = b"""<!DOCTYPE html>
<html><head><title>MockApp - 0xDATE test target</title>
<meta name="generator" content="MockApp 1.0">
<script src="/static/app.js"></script>
</head>
<body>
<h1>MockApp</h1>
<form method="post" action="/login"><input type="password" name="password"></form>
<a href="/admin">admin</a> <a href="/search?q=test">search</a>
<a href="/login">login</a> <a href="/api/users">api users</a>
</body></html>
"""

from tests.fixtures_secrets import FAKE_AWS_KEY_ID, FAKE_JWT

# Fake secret-shaped fixture strings are assembled at runtime
# (tests/fixtures_secrets.py) so no credential-looking literals live in the
# repository. Placeholders below are substituted at import time.
_APP_JS_TEMPLATE = """
// MockApp frontend bundle (test fixture)
var API_BASE = "/api";
fetch("/api/users");
fetch("/api/users/1");
fetch("/api/admin/users");
fetch("/api/cors");
fetch("/api/data");
fetch("/api/error");
axios.get('/api/v2/reports');
xhr.open("GET", "/api/orders/123");
var config = {
  apiKey: "__FAKE_AWS_KEY__",
  baseUrl: "https://api.mockapp.local/v1",
  endpoint: "/graphql"
};
var token = "__FAKE_JWT__";
var ws = new WebSocket("wss://ws.mockapp.local/live");
function renderComment() {
  var comment = location.hash.slice(1);
  document.getElementById("out").innerHTML = comment;
}
window.addEventListener("message", function(e) { eval(e.data); });
/*! jquery v3.6.0 */
/*! lodash.js 4.17.21 */
//# sourceMappingURL=app.js.map
"""

APP_JS = (_APP_JS_TEMPLATE
          .replace("__FAKE_AWS_KEY__", FAKE_AWS_KEY_ID)
          .replace("__FAKE_JWT__", FAKE_JWT)
          .encode())

APP_JS_MAP = json.dumps({
    "version": 3,
    "sources": ["app.js"],
    "names": [],
    "mappings": "AAAA",
}).encode()

ENV_FILE = b"""DATABASE_URL=postgres://mock:secret@db.mockapp.local:5432/app
API_KEY=mockapikey123456789
STRIPE_SECRET=sk_test_mock0001
"""

GIT_HEAD = b"ref: refs/heads/main\n"

SWAGGER = json.dumps({
    "openapi": "3.0.0",
    "info": {"title": "MockApp API", "version": "1.0"},
    "paths": {"/users": {"get": {"summary": "list users"}}},
}).encode()

USERS = json.dumps([
    {"id": 1, "email": "alice@example.com", "password_hash": "$2b$10$mockhash"},
    {"id": 2, "email": "bob@example.com", "password_hash": "$2b$10$mockhash2"},
]).encode()

USER_1 = json.dumps({"id": 1, "email": "alice@example.com", "internal_note": "vip"}).encode()
USER_2 = json.dumps({"id": 2, "email": "bob@example.com", "internal_note": "standard"}).encode()

ME_RESPONSE = json.dumps({"id": 1, "email": "alice@example.com", "role": "user"}).encode()

GRAPHQL_INTROSPECTION = json.dumps({
    "data": {"__schema": {"queryType": {"name": "Query"}}}
}).encode()

SITEMAP = b"""<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>/</loc></url>
  <url><loc>/search</loc></url>
  <url><loc>/api/users</loc></url>
</urlset>
"""

ROBOTS = b"""User-agent: *
Disallow: /admin
Disallow: /private
Allow: /search
"""

ERROR_BODY = b"""<html><body><h1>500</h1>
<pre>Traceback (most recent call last):
  File "/app/views.py", line 42, in handler
    raise ValueError("mock failure")
ValueError: mock failure</pre></body></html>"""


class MockHandler(BaseHTTPRequestHandler):
    server_version = "MockApp/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # silence request logging in tests
        pass

    # -- helpers ------------------------------------------------------------------

    def _send(self, status: int, body: bytes = b"", content_type: str = "text/html; charset=utf-8",
              headers: Optional[dict] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    # -- routing --------------------------------------------------------------------

    def do_GET(self):  # noqa: N802
        parts = urlsplit(self.path)
        path = parts.path
        query = parse_qs(parts.query)

        if path == "/" or path == "/index.html":
            self._send(200, INDEX_HTML)
        elif path == "/static/app.js":
            self._send(200, APP_JS, "application/javascript")
        elif path == "/static/app.js.map":
            self._send(200, APP_JS_MAP, "application/json")
        elif path == "/.env":
            self._send(200, ENV_FILE, "text/plain")
        elif path == "/.git/HEAD":
            self._send(200, GIT_HEAD, "text/plain")
        elif path == "/swagger.json":
            self._send(200, SWAGGER, "application/json")
        elif path == "/api/users":
            self._send(200, USERS, "application/json")
        elif re.match(r"^/api/users/\d+$", path):
            uid = int(path.rsplit("/", 1)[-1])
            self._send(200, USER_1 if uid == 1 else USER_2, "application/json")
        elif path == "/api/me":
            self._send(200, ME_RESPONSE, "application/json")
        elif path == "/api/cors":
            origin = self.headers.get("Origin", "")
            headers = {"Access-Control-Allow-Credentials": "true"}
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Vary"] = "Origin"
            self._send(200, json.dumps({"ok": True}).encode(), "application/json", headers)
        elif path == "/api/error":
            self._send(500, ERROR_BODY)
        elif path == "/api/data":
            self._send(200, json.dumps({"data": [1, 2, 3]}).encode(), "application/json")
        elif path == "/admin":
            self._send(403, b"<html>forbidden</html>")
        elif path == "/login":
            self._send(200, b"<html><form method='post'><input type='password' name='password'></form></html>")
        elif path == "/search":
            q = (query.get("q") or [""])[0]
            self._send(200, f"<html>results for {q}</html>".encode())
        elif path == "/sitemap.xml":
            self._send(200, SITEMAP, "application/xml")
        elif path == "/robots.txt":
            self._send(200, ROBOTS, "text/plain")
        elif path == "/redirect":
            self._send(302, b"", headers={"Location": "/"})
        elif path == "/redirect-out":
            self._send(302, b"", headers={"Location": "https://evil.example.com/steal"})
        elif path == "/secure-headers":
            self._send(200, b"<html>ok</html>", headers={
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'",
                "Set-Cookie": "session=abc123; HttpOnly; Secure; SameSite=Strict",
            })
        elif path == "/notfound":
            self._send(404, b"<html>not found</html>")
        else:
            self._send(404, b"<html>not found</html>")

    def do_HEAD(self):  # noqa: N802
        self.do_GET()

    def do_OPTIONS(self):  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path == "/api/data":
            self._send(204, b"", headers={"Allow": "GET,POST,PUT,DELETE,OPTIONS"})
        elif parts.path == "/api/cors":
            self._send(204, b"", headers={
                "Allow": "GET,OPTIONS",
                "Access-Control-Allow-Methods": "GET,POST",
                "Access-Control-Allow-Headers": "*",
            })
        else:
            self._send(204, b"", headers={"Allow": "GET,HEAD,OPTIONS"})

    def do_POST(self):  # noqa: N802
        parts = urlsplit(self.path)
        path = parts.path
        body = self._read_body()

        if path == "/login":
            # NoSQL-injection divergence: dict values ($ne) -> 200, strings -> 400.
            try:
                data = json.loads(body or b"{}")
            except ValueError:
                data = {}
            if any(isinstance(v, dict) for v in data.values()):
                self._send(200, json.dumps({"status": "ok", "user": "admin"}).encode(),
                           "application/json")
            else:
                self._send(400, json.dumps({"error": "invalid credentials"}).encode(),
                           "application/json")
        elif path == "/graphql":
            self._send(200, GRAPHQL_INTROSPECTION, "application/json")
        elif path == "/api/cors":
            origin = self.headers.get("Origin", "")
            headers = {"Access-Control-Allow-Credentials": "true"}
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
            self._send(200, json.dumps({"ok": True}).encode(), "application/json", headers)
        else:
            self._send(404, b"<html>not found</html>")

    def do_PUT(self):  # noqa: N802
        self.do_POST()

    def do_DELETE(self):  # noqa: N802
        parts = urlsplit(self.path)
        if parts.path == "/api/data":
            self._send(200, b"deleted", "text/plain")
        else:
            self._send(404, b"")


class MockApp:
    """Context-managed mock server on 127.0.0.1 with an ephemeral port."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0):
        self._server = ThreadingHTTPServer((host, port), MockHandler)
        self.host, self.port = self._server.server_address[:2]
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "MockApp":
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread:
            self._thread.join(timeout=5)

    def __enter__(self) -> "MockApp":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    app = MockApp(port=port).start()
    print(f"mock app listening on {app.base_url} (ctrl-c to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        app.stop()