"""A tiny local HTTP target used only by the test suite.

Each endpoint intentionally exercises one behaviour a rule should recognise, so
tests never need an external lab. The server binds to 127.0.0.1 on an
ephemeral port.
"""

from __future__ import annotations

import html
import http.server
import json
import time
import urllib.parse
import urllib.request

# In-memory store for the stored-XSS endpoint (test-session scoped).
STORED_COMMENTS: list[str] = []


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass

    def _respond(self, status, body, headers=None):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def _respond_json(self, data, status=200):
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def _read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length)

    def _route(self, method):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        form = {}
        raw_body = b""
        if method == "POST":
            raw_body = self._read_body()
            ctype = self.headers.get("Content-Type", "")
            if "multipart/form-data" not in ctype:
                if "application/json" in ctype:
                    try:
                        form = json.loads(raw_body.decode("utf-8", "replace"))
                    except Exception:
                        form = {}
                else:
                    form = dict(
                        urllib.parse.parse_qsl(
                            raw_body.decode("utf-8", "replace"), keep_blank_values=True
                        )
                    )
        params = query or form

        if path == "/":
            self._respond(
                200,
                "<html><body>"
                "<a href='/sqli_error?id=1'>sqli_error</a> "
                "<a href='/sqli_bool?id=1'>sqli_bool</a> "
                "<a href='/sqli_time?id=1'>sqli_time</a> "
                "<a href='/ssrf?url=about:blank'>ssrf</a> "
                "<a href='/xss?q=hello'>xss</a> "
                "<a href='/stored_xss'>stored_xss</a> "
                "<a href='/safe?q=hello'>safe</a> "
                "<a href='/headers'>headers</a> "
                "<a href='/csrf'>csrf</a> "
                "<a href='/csrf_protected'>csrf_protected</a> "
                "<a href='/upload'>upload</a> "
                "<a href='/protected?id=1'>protected</a> "
                "<a href='http://evil.example/'>external</a> "
                "<form action='/sqli_bool' method='GET'>"
                "<input type='text' name='id' value='1'>"
                "<input type='submit' name='Submit' value='Submit'></form>"
                "</body></html>",
            )
        elif path == "/sqli_error":
            value = params.get("id", "1")
            if "'" in value or '"' in value:
                self._respond(
                    200,
                    "<html><body>You have an error in your SQL syntax; "
                    "check the manual that corresponds to your MySQL server "
                    "version for the right syntax to use near '1' at line 1</body></html>",
                )
            else:
                self._respond(200, "<html><body>User ID exists in the database.</body></html>")
        elif path == "/sqli_bool":
            value = params.get("id", "1")
            if "'1'='2" in value:
                self._respond(200, "<html><body>No results.</body></html>")
            else:
                self._respond(200, "<html><body>User ID exists in the database.</body></html>")
        elif path == "/sqli_time":
            value = (params.get("id") or "").lower()
            if "sleep(" in value or "pg_sleep" in value or "waitfor delay" in value:
                time.sleep(3)
                self._respond(200, "<html><body>slow query done</body></html>")
            else:
                self._respond(200, "<html><body>fast query done</body></html>")
        elif path == "/ssrf":
            target = params.get("url", "")
            if not target:
                self._respond(400, "missing url")
                return
            try:
                allowed_hosts = {"127.0.0.1", "localhost"}
                host = urllib.parse.urlsplit(target).hostname
                if host not in allowed_hosts:
                    self._respond(200, "blocked")
                    return
                with urllib.request.urlopen(target, timeout=3) as resp:
                    body = resp.read().decode("utf-8", "replace")
                self._respond(200, body)
            except Exception:
                self._respond(200, "fetch failed")
        elif path == "/ssrf-canary":
            self._respond(200, "SSRF_CANARY_HIT")
        elif path == "/xss":
            self._respond(200, f"<html><body><p>{params.get('q', '')}</p></body></html>")
        elif path == "/safe":
            self._respond(
                200, f"<html><body><p>{html.escape(params.get('q', ''))}</p></body></html>"
            )
        elif path == "/stored_xss":
            if method == "POST":
                comment = form.get("comment", "")
                if comment:
                    STORED_COMMENTS.append(comment)
                self._respond(200, "<html><body>saved</body></html>")
            else:
                comments = "".join(f"<li>{c}</li>" for c in STORED_COMMENTS)
                self._respond(
                    200,
                    "<html><body><ul>"
                    + comments
                    + "</ul>"
                    "<form action='/stored_xss' method='POST'>"
                    "<input type='text' name='comment' value='hello'>"
                    "<input type='submit' name='Submit' value='Submit'></form>"
                    "</body></html>",
                )
        elif path == "/csrf":
            self._respond(
                200,
                "<html><body>"
                "<form action='/csrf' method='POST'>"
                "<input type='text' name='name' value='x'>"
                "<input type='submit' name='Submit' value='Submit'></form>"
                "</body></html>",
            )
        elif path == "/csrf_protected":
            self._respond(
                200,
                "<html><body>"
                "<form action='/csrf_protected' method='POST'>"
                "<input type='hidden' name='csrf_token' value='abc123'>"
                "<input type='text' name='name' value='x'>"
                "<input type='submit' name='Submit' value='Submit'></form>"
                "</body></html>",
            )
        elif path == "/upload":
            if method == "POST":
                raw = raw_body.decode("utf-8", "replace")
                if "text/html" in raw:
                    self._respond(201, "<html><body>uploaded</body></html>")
                else:
                    self._respond(415, "<html><body>unsupported type</body></html>")
            else:
                self._respond(
                    200,
                    "<html><body>"
                    "<form action='/upload' method='POST' enctype='multipart/form-data'>"
                    "<input type='file' name='file'>"
                    "<input type='submit' name='Submit' value='Submit'></form>"
                    "</body></html>",
                )
        elif path == "/upload_safe":
            self._respond(415, "<html><body>unsupported type</body></html>")
        elif path == "/headers":
            self._respond(200, "<html><body>ok</body></html>")
        elif path == "/protected":
            self._respond(302, "", headers={"Location": "/login.php"})
        elif path == "/login.php":
            self._respond(200, "<html><body>Login page</body></html>")
        elif path == "/api/login":
            username = (form or {}).get("username", "")
            if username == "student":
                self._respond_json({"token": "test-token-123", "user": {"role": "student"}})
            else:
                self._respond_json({"code": "AUTH_INVALID_CREDENTIALS"}, status=401)
        elif path == "/api/sqli_login":
            username = (form or {}).get("username", "")
            if "'" in username or '"' in username:
                self._respond_json(
                    {"error": "You have an error in your SQL syntax; "
                              "check the manual that corresponds to your MySQL server version"}
                )
            else:
                self._respond_json({"ok": True})
        elif path == "/api/sqli_bypass_login":
            username = (form or {}).get("username", "")
            if "'" in username or "OR" in username.upper():
                self._respond_json({"token": "admin-token", "user": {"role": "admin"}})
            else:
                self._respond_json({"code": "AUTH_INVALID_CREDENTIALS"}, status=401)
        elif path.startswith("/api/items/"):
            # vulnerable: returns data for any id (no ownership check)
            self._respond_json({"item": {"id": path.rsplit("/", 1)[-1], "owner": "other"}})
        elif path == "/api/login_fail":
            self._respond_json({"code": "AUTH_INVALID_CREDENTIALS"}, status=401)
        else:
            self._respond(404, "<html><body>not found</body></html>")


def make_server(port: int = 0):
    return http.server.ThreadingHTTPServer(("127.0.0.1", port), _Handler)
