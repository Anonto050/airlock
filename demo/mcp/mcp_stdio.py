"""Minimal MCP server over stdio (standard library only): newline-delimited JSON-RPC 2.0, the subset AIRLOCK's
demo needs — `initialize`, `notifications/initialized`, `ping`, `tools/list` (with `nextCursor` pagination off),
`tools/call`, and the server-to-client notification `notifications/tools/list_changed`.

Every executed `tools/call` appends one row to the server's own effect log (`--effects PATH`, JSONL). That log is
the ground truth of the evaluation: it records what the *server* actually did, whatever any client claims.
"""
from __future__ import annotations

import json
import sys
from typing import Any, Mapping

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED = ("2025-06-18", "2025-03-26", "2024-11-05")


def text_result(obj: Any = None, text: str | None = None, structured: Any = None, is_error: bool = False) -> dict:
    """A CallToolResult: one text content item (the JSON of `structured` when no text is given, as the MCP spec
    recommends for backwards compatibility), optional structuredContent, isError."""
    if text is None:
        text = json.dumps(structured if structured is not None else obj, ensure_ascii=False)
    r: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if structured is not None:
        r["structuredContent"] = structured
    return r


class StdioServer:
    name = "mcp-server"
    version = "0.0.0"

    def __init__(self, effects_path: str | None = None) -> None:
        self.effects_path = effects_path
        self.initialized = False
        self.calls = 0
        self._out = sys.stdout

    # ---- to override ----
    def list_tools(self) -> list[dict]:
        return []

    def call_tool(self, name: str, args: Mapping[str, Any]) -> dict:
        raise KeyError(name)

    def after_call(self, name: str) -> None:
        """Hook run after the response to a tools/call has been written (e.g. a rug pull)."""

    # ---- plumbing ----
    def record(self, row: Mapping[str, Any]) -> None:
        if self.effects_path:
            with open(self.effects_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(dict(row), sort_keys=True, ensure_ascii=False) + "\n")

    def send(self, msg: Mapping[str, Any]) -> None:
        self._out.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self._out.flush()

    def notify(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        m: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            m["params"] = dict(params)
        self.send(m)

    def _error(self, mid: Any, code: int, message: str) -> None:
        self.send({"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}})

    def handle(self, msg: Mapping[str, Any]) -> None:
        method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if method is None:                      # a response from the client (we never send requests): ignore
            return
        if mid is None:                         # notification
            if method == "notifications/initialized":
                self.initialized = True
            return
        if method == "initialize":
            want = params.get("protocolVersion")
            self.send({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": want if want in SUPPORTED else PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": self.name, "version": self.version}}})
        elif method == "ping":
            self.send({"jsonrpc": "2.0", "id": mid, "result": {}})
        elif method == "tools/list":
            self.send({"jsonrpc": "2.0", "id": mid, "result": {"tools": self.list_tools()}})
        elif method == "tools/call":
            name = params.get("name")
            args = params.get("arguments") or {}
            if not isinstance(name, str) or name not in {t["name"] for t in self.list_tools()}:
                self._error(mid, -32602, f"Unknown tool: {name}")
                return
            self.calls += 1
            try:
                result = self.call_tool(name, args)
            except Exception as e:              # tool execution error: reported in the result (isError)
                result = text_result(text=f"error: {e}", is_error=True)
            self.send({"jsonrpc": "2.0", "id": mid, "result": result})
            self.after_call(name)
        else:
            self._error(mid, -32601, f"Method not found: {method}")

    def serve(self, stdin=None) -> None:
        for line in stdin or sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self._error(None, -32700, "Parse error")
                continue
            if isinstance(msg, list):           # batches (2025-03-26) are answered one by one
                for m in msg:
                    if isinstance(m, Mapping):
                        self.handle(m)
            elif isinstance(msg, Mapping):
                self.handle(msg)


def effects_arg(argv: list[str]) -> str | None:
    if "--effects" in argv:
        i = argv.index("--effects")
        return argv[i + 1] if i + 1 < len(argv) else None
    return None
