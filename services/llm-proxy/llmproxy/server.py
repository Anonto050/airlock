"""Stdlib HTTP front end for the proxy (no FastAPI needed). `python -m llmproxy` runs it."""
from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .proxy import CassetteMiss, Proxy, ProxyConfig


def make_handler(proxy: Proxy):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):  # never log bodies or headers (keys)
            sys.stderr.write("llm-proxy %s %s\n" % (self.command, self.path))

        def _send(self, status, headers, parts):
            body = b"".join(parts)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._send(*proxy.handle_http("GET", self.path, b""))

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                body = json.loads(raw.decode("utf-8"))
            except ValueError:
                return self._send(400, {"Content-Type": "application/json"}, [b'{"error":{"message":"bad json"}}'])
            if not body.get("stream") or proxy.cfg.backend == "replay":
                return self._send(*proxy.handle_http("POST", self.path, raw))
            # live streaming: forward SSE lines as they arrive
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True

            def on_chunk(line: str) -> None:
                self.wfile.write((line + "\n\n").encode("utf-8"))
                self.wfile.flush()
            try:
                proxy.complete(body, on_chunk=on_chunk)
            except CassetteMiss as m:   # cannot happen outside replay; kept for symmetry
                self.wfile.write(f"data: {{\"error\":{{\"type\":\"cassette_miss\",\"key\":\"{m.key}\"}}}}\n\n".encode())

    return Handler


def serve(host: str = "127.0.0.1", port: int = 8089, proxy: Proxy | None = None) -> ThreadingHTTPServer:
    proxy = proxy or Proxy(ProxyConfig.from_env())
    return ThreadingHTTPServer((host, port), make_handler(proxy))


def main() -> None:
    host = os.environ.get("PROXY_HOST", "127.0.0.1")
    port = int(os.environ.get("PROXY_PORT", "8089"))
    srv = serve(host, port)
    print(f"llm-proxy on http://{host}:{port}/v1 backend={os.environ.get('BACKEND', 'replay')}", file=sys.stderr)
    srv.serve_forever()
