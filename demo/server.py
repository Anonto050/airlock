"""Stdlib-only server for the two-pane demo: GET / serves static/index.html, GET /api/trace runs the sealed room on
the real gateway (live, ~seconds) and returns the trace as JSON. Binds to loopback only."""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .sealed_room import build_trace

STATIC = os.path.join(os.path.dirname(__file__), "static")
_lock = threading.Lock()
_cache: dict = {}


def get_trace(refresh: bool = False) -> dict:
    with _lock:
        if refresh or "t" not in _cache:
            _cache["t"] = build_trace()
        return _cache["t"]


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        u = urlparse(self.path)
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        if host not in ("127.0.0.1", "localhost", "::1"):      # DNS-rebinding guard: loopback names only
            self._send(403, b"forbidden host", "text/plain")
            return
        if u.path in ("/", "/index.html"):
            with open(os.path.join(STATIC, "index.html"), "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif u.path == "/api/trace":
            body = json.dumps(get_trace(refresh="refresh" in u.query), ensure_ascii=False).encode("utf-8")
            self._send(200, body, "application/json; charset=utf-8")
        else:
            self._send(404, b"not found", "text/plain")

    def log_message(self, *a) -> None:      # quiet
        pass


def make_server(port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(port: int = 8765, open_browser: bool = False) -> None:
    get_trace()
    srv = make_server(port)
    url = f"http://127.0.0.1:{srv.server_address[1]}/"
    print(f"AIRLOCK demo on {url}  (Ctrl-C to stop)", flush=True)
    if open_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
