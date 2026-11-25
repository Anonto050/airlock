"""Fixtures: a loopback fake OpenAI server (no external network) and the llmproxy import path."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


class FakeOpenAI:
    """Scripted responses; `fail_first` = list of (status, body) returned before the real answer."""

    def __init__(self):
        self.requests = []
        self.fail_first = []
        self.reply_text = "Done."
        self.tool_call = None

    def response(self, body):
        msg = {"role": "assistant", "content": self.reply_text}
        if self.tool_call:
            msg = {"role": "assistant", "content": None, "tool_calls": [self.tool_call]}
        return {"id": "cmpl-1", "object": "chat.completion", "model": body["model"] + "-exact",
                "choices": [{"index": 0, "finish_reason": "stop", "message": msg}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2}}

    def chunks(self, body):
        out = [{"id": "cmpl-1", "model": body["model"] + "-exact",
                "choices": [{"index": 0, "delta": {"role": "assistant"}}]}]
        if self.tool_call:
            tc = self.tool_call
            out.append({"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "id": tc["id"], "type": "function", "function": {"name": tc["function"]["name"], "arguments": ""}}]}}]})
            args = tc["function"]["arguments"]
            for i in range(0, len(args), 5):
                out.append({"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": args[i:i + 5]}}]}}]})
        else:
            for w in self.reply_text.split(" "):
                out.append({"choices": [{"index": 0, "delta": {"content": w + " "}}]})
        out.append({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 3, "completion_tokens": 2}})
        return ["data: " + json.dumps(c) for c in out] + ["data: [DONE]"]


@pytest.fixture
def fake_openai():
    fake = FakeOpenAI()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            fake.requests.append({"body": body, "auth": self.headers.get("Authorization")})
            if fake.fail_first:
                status, payload = fake.fail_first.pop(0)
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            if body.get("stream"):
                data = "".join(l + "\n\n" for l in fake.chunks(body)).encode()
                ctype = "text/event-stream"
            else:
                data = json.dumps(fake.response(body)).encode()
                ctype = "application/json"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    fake.base_url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
    yield fake
    srv.shutdown()
    srv.server_close()
