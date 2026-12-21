"""Deliberately vulnerable Python target for OmniBurp end-to-end QA (loopback only).

  GET  /api/hello?name=     Jinja2 template built from user input            (SSTI)
  POST /api/greet {"name"}  same, JSON body                                  (SSTI)
  GET  /api/safe?name=      value passed as a template *variable*            (safe reference)
  GET  /api/prefs           base64 pickle in the `prefs` cookie              (deserialization)

The pickle sink uses an allow-list Unpickler: it shows every observable symptom (UnpicklingError tracebacks) while the
lab itself cannot be used for code execution. The SSTI sink is real Jinja2 and therefore really exploitable — bind to
127.0.0.1 only (the default) and run it for tests.

Usage: python py_lab.py [port]   — prints "READY <port>" once listening.
"""
import base64
import io
import json
import pickle
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import jinja2

ENV = jinja2.Environment()


class SafeUnpickler(pickle.Unpickler):
    ALLOWED = {("builtins", "dict"), ("builtins", "list"), ("builtins", "str"), ("builtins", "int")}

    def find_class(self, module, name):
        if (module, name) in self.ALLOWED:
            return super().find_class(module, name)
        raise pickle.UnpicklingError("global '%s.%s' is forbidden" % (module, name))


def default_prefs():
    return base64.b64encode(pickle.dumps({"theme": "dark", "lang": "en"}, protocol=4)).decode()


class Handler(BaseHTTPRequestHandler):
    server_version = "LabPy/1.0"

    def log_message(self, *args):
        pass

    def send(self, status, body, ctype="application/json", headers=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def cookies(self):
        out = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                out[k.strip()] = v.strip()
        return out

    def render(self, name):
        try:
            # VULNERABLE: user input becomes part of the template source
            return 200, ENV.from_string("<p>Hello " + name + "!</p>").render()
        except Exception as e:  # template syntax errors leak the engine
            return 500, "jinja2.exceptions.%s: %s" % (type(e).__name__, e)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        if u.path == "/api/hello":
            st, html = self.render(q.get("name", "guest"))
            return self.send(st, json.dumps({"html": html}) if st == 200 else html, "application/json" if st == 200 else "text/plain")
        if u.path == "/api/safe":
            html = ENV.from_string("<p>Hello {{ name }}!</p>").render(name=q.get("name", "guest"))
            return self.send(200, json.dumps({"html": html}))
        if u.path == "/api/prefs":
            raw = self.cookies().get("prefs")
            if not raw:
                return self.send(200, json.dumps({"prefs": {"theme": "light"}}), headers={"Set-Cookie": "prefs=" + default_prefs() + "; Path=/"})
            try:
                prefs = SafeUnpickler(io.BytesIO(base64.b64decode(raw))).load()
                return self.send(200, json.dumps({"prefs": prefs}))
            except Exception:
                return self.send(500, traceback.format_exc(), "text/plain")
        return self.send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        if u.path == "/api/greet":
            try:
                body = json.loads(raw)
            except ValueError:
                return self.send(400, json.dumps({"error": "invalid json"}))
            st, html = self.render(str(body.get("name", "guest")))
            return self.send(st, json.dumps({"message": html}) if st == 200 else html, "application/json" if st == 200 else "text/plain")
        return self.send(404, json.dumps({"error": "not found"}))


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    httpd.daemon_threads = True
    print("READY %d" % httpd.server_address[1], flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
