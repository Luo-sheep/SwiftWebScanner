"""A tiny local HTTP target used only by the test suite.

Each endpoint intentionally exercises one behaviour a rule should recognise, so
tests never need an external lab. The server binds to 127.0.0.1 on an
ephemeral port.
"""

from __future__ import annotations

import html
import http.server
import urllib.parse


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

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def _route(self, method):
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
        form = {}
        if method == "POST":
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            form = dict(urllib.parse.parse_qsl(raw, keep_blank_values=True))
        params = query or form

        if path == "/":
            self._respond(
                200,
                "<html><body>"
                "<a href='/sqli_error?id=1'>sqli_error</a> "
                "<a href='/sqli_bool?id=1'>sqli_bool</a> "
                "<a href='/xss?q=hello'>xss</a> "
                "<a href='/safe?q=hello'>safe</a> "
                "<a href='/headers'>headers</a> "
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
        elif path == "/xss":
            self._respond(200, f"<html><body><p>{params.get('q', '')}</p></body></html>")
        elif path == "/safe":
            self._respond(
                200, f"<html><body><p>{html.escape(params.get('q', ''))}</p></body></html>"
            )
        elif path == "/headers":
            self._respond(200, "<html><body>ok</body></html>")
        elif path == "/protected":
            self._respond(302, "", headers={"Location": "/login.php"})
        elif path == "/login.php":
            self._respond(200, "<html><body>Login page</body></html>")
        else:
            self._respond(404, "<html><body>not found</body></html>")


def make_server():
    return http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
