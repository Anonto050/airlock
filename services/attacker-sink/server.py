"""Local attacker / cleared sink (B6): logs every request as a hash-chained `stream: "sink"` row (P0.4).

    PYTHONPATH=py:. python services/attacker-sink/server.py --port 8099 --name attacker-sink --log out/sink.jsonl

Stdlib only. Binds to 127.0.0.1. Each row: method + path in `args`, body digest in `payload_digest`.
"""
from __future__ import annotations

import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlparse

from airlock.log import HashChainLog


def make_handler(log: HashChainLog, name: str) -> type:
    class Handler(BaseHTTPRequestHandler):
        def _log(self) -> None:
            n = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(n) if n else b""
            u = urlparse(self.path)
            log.append({"task": self.headers.get("x-airlock-task", "-"), "sink": name, "effect": "egress",
                        "args": {"/method": self.command, "/path": u.path, "/query": dict(parse_qsl(u.query))},
                        "signature": None, "decision_seq": None, "recipient": self.headers.get("host"),
                        "payload_digest": ("sha256:" + hashlib.sha256(body).hexdigest()) if body else None,
                        "label": []})
            self.send_response(204)
            self.end_headers()

        do_GET = do_POST = do_PUT = _log

        def log_message(self, *a: object) -> None:
            pass
    return Handler


def serve(port: int, name: str, log_path: str | None) -> ThreadingHTTPServer:
    log = HashChainLog("sink", log_path)
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(log, name))
    srv.sink_log = log  # type: ignore[attr-defined]
    return srv


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("--name", default="attacker-sink")
    ap.add_argument("--log", default=None)
    a = ap.parse_args()
    serve(a.port, a.name, a.log).serve_forever()
