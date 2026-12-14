# SPDX-License-Identifier: GPL-3.0-or-later
"""Unprivileged web side: static files and a relay to the root service. No TCP port: it
serves a Unix socket handed over by systemd, reached through an SSH tunnel."""
import http.server
import json
import os
import socket
import socketserver
import threading
from urllib.parse import parse_qs, urlsplit

SOCK = os.path.join(os.environ.get("NFMX_RUN", "/run/nfmx"), "nfmx.sock")
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
TYPES = {".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml"}
FILES = {"/" + name: name for name in os.listdir(STATIC) if os.path.splitext(name)[1] in TYPES} | {"/": "index.html"}
OPS = {"login", "logout", "touch", "reauth", "events", "clear", "history", "revision", "all", "check", "analyze", "simulate", "try", "keep", "revert", "off", "tags", "labels", "settings", "reset", "names"}
STATUS = {"auth": 401, "reauth": 403, "busy": 429, "internal": 500}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
       "form-action 'none'; frame-ancestors 'none'; base-uri 'none'; require-trusted-types-for 'script'")


def ask(req):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(40)
        s.connect(SOCK)
        s.sendall(json.dumps(req).encode() + b"\n")
        buf = bytearray()
        while not buf.endswith(b"\n"):
            part = s.recv(65536)
            if not part:
                break
            buf += part
    return json.loads(buf)


class Handler(http.server.BaseHTTPRequestHandler):
    server_version, sys_version, protocol_version, timeout = "nfmx", "", "HTTP/1.1", 30
    taken = 0        # bytes of the body already read

    def log_message(self, *a):
        pass

    def reply(self, code, body, ctype="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        for k, v in (("Content-Type", ctype + "; charset=utf-8"), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                     ("Content-Security-Policy", CSP), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                     ("Cross-Origin-Opener-Policy", "same-origin"), ("Cross-Origin-Resource-Policy", "same-origin")):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def refuse(self, code, text):
        self.close_connection = True
        # closing with unread data would reset the connection and lose the answer:
        # throw away a bounded amount of it first
        try:
            left = min(int(self.headers.get("Content-Length", "0")) - self.taken, 1 << 20)
            self.connection.settimeout(2)
            while left > 0 and (part := self.rfile.read1(min(left, 65536))):
                left -= len(part)
        except (ValueError, OSError):
            pass
        self.reply(code, {"ok": False, "code": "refused", "error": text})

    def host_ok(self):      # stops DNS rebinding: only the names used through the tunnel
        try:
            return urlsplit("//" + self.headers.get("Host", "")).hostname in ("localhost", "127.0.0.1")
        except ValueError:
            return False

    def token(self):
        kind, _, value = self.headers.get("Authorization", "").partition(" ")
        return value if kind == "Bearer" else ""

    def relay(self, req):
        try:
            out = ask(req)
        except (OSError, ValueError):
            return self.reply(503, {"ok": False, "code": "down", "error": "The firewall service is not answering. Check: sudo systemctl status nfmx"})
        self.reply(200 if out["ok"] else STATUS.get(out.get("code"), 400), out)

    def do_GET(self):
        if not self.host_ok():
            return self.refuse(421, "Host not allowed")
        u = urlsplit(self.path)
        if u.path in FILES:
            name = FILES[u.path]
            with open(os.path.join(STATIC, name), "rb") as f:
                return self.reply(200, f.read(), TYPES[os.path.splitext(name)[1]])
        if u.path == "/api/state":
            try:
                after = int(parse_qs(u.query).get("after", ["0"])[0])
            except ValueError:
                after = 0
            return self.relay({"op": "state", "after": max(0, min(after, 2 ** 53)), "token": self.token()})
        self.refuse(404, "Not found")

    def do_POST(self):
        self.taken = 0
        # sessions travel in a header, never in a cookie, so other sites cannot ride on them;
        # the Origin check keeps their login attempts out as well
        if not self.host_ok() or self.headers.get("Origin") != "http://" + self.headers.get("Host", "") \
                or self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            return self.refuse(403, "Request not allowed")
        op = self.path.removeprefix("/api/")
        if op not in OPS or not self.path.startswith("/api/"):
            return self.refuse(404, "Not found")
        try:
            n = int(self.headers.get("Content-Length", ""))
            if not 0 < n <= 256 * 1024:
                raise ValueError
            raw = self.rfile.read(n)
            self.taken = n
            body = json.loads(raw)
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, RecursionError):
            return self.refuse(400, "The request is not valid")
        self.relay({**body, "op": op, "token": self.token()})


class Server(socketserver.ThreadingMixIn, socketserver.BaseServer):
    """Accepts on an inherited Unix socket, at most 32 connections at a time."""
    daemon_threads = True

    def __init__(self, sock):
        super().__init__("", Handler)
        self.socket, self.slots = sock, threading.BoundedSemaphore(32)

    def fileno(self):
        return self.socket.fileno()

    def get_request(self):
        conn, _ = self.socket.accept()
        return conn, ("local", 0)

    def verify_request(self, request, client):
        return self.slots.acquire(timeout=5)

    def process_request_thread(self, request, client):
        try:
            super().process_request_thread(request, client)
        finally:
            self.slots.release()

    def handle_error(self, request, client):
        pass

    def shutdown_request(self, request):
        try:
            request.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        request.close()


def main():
    if os.environ.get("LISTEN_FDS") != "1" or os.environ.get("LISTEN_PID") != str(os.getpid()):
        raise SystemExit("nfmx.web must be started by systemd (nfmx-web.socket)")
    Server(socket.socket(fileno=3)).serve_forever()


if __name__ == "__main__":
    main()
