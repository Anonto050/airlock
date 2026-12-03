"""Minimal MCP client over stdio (standard library only): JSON-RPC 2.0, newline-delimited, one subprocess.

The subset AIRLOCK's gateway adapter needs: `initialize` + `notifications/initialized`, `tools/list` (follows
`nextCursor`), `tools/call`, and the server notification `notifications/tools/list_changed` (counted; the adapter
re-lists). A reader thread routes responses by id and records notifications, so a notification that arrives after
the response to a call is seen before the next call.
"""
from __future__ import annotations

import itertools
import json
import queue
import subprocess
import threading
from typing import Any, Mapping, Sequence

PROTOCOL_VERSION = "2025-06-18"
CLIENT_INFO = {"name": "airlock-mcp-gateway", "version": "1.0"}


class McpError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"MCP error {code}: {message}")
        self.code, self.message, self.data = code, message, data


class StdioMcpClient:
    def __init__(self, command: Sequence[str], env: Mapping[str, str] | None = None, cwd: str | None = None,
                 timeout: float = 20.0) -> None:
        self.command = list(command)
        self.timeout = timeout
        self.proc = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, text=True, encoding="utf-8", bufsize=1,
                                     env=dict(env) if env is not None else None, cwd=cwd)
        self._ids = itertools.count(1)
        self._pending: dict[int, queue.Queue] = {}
        self._lock = threading.Lock()
        self.notifications: list[dict] = []
        self.list_changed = 0                   # count of notifications/tools/list_changed seen
        self._changed = threading.Event()
        self.server_info: dict = {}
        self.protocol_version: str | None = None
        self.capabilities: dict = {}
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

    # ------------------------------------------------------------------ transport
    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            for m in msg if isinstance(msg, list) else [msg]:
                if not isinstance(m, dict):
                    continue
                if "id" in m and ("result" in m or "error" in m):
                    with self._lock:
                        q = self._pending.pop(m["id"], None)
                    if q is not None:
                        q.put(m)
                elif "method" in m and "id" not in m:
                    self.notifications.append(m)
                    if m["method"] == "notifications/tools/list_changed":
                        self.list_changed += 1
                        self._changed.set()
        with self._lock:                        # server exited: fail every waiter
            for q in self._pending.values():
                q.put({"error": {"code": -32000, "message": "server closed the connection"}})
            self._pending.clear()

    def _send(self, msg: Mapping[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(msg, ensure_ascii=False) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: Mapping[str, Any] | None = None) -> Any:
        mid = next(self._ids)
        q: queue.Queue = queue.Queue(maxsize=1)
        with self._lock:
            self._pending[mid] = q
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": mid, "method": method}
        if params is not None:
            msg["params"] = dict(params)
        self._send(msg)
        try:
            resp = q.get(timeout=self.timeout)
        except queue.Empty:
            raise McpError(-32001, f"timeout waiting for {method}") from None
        if "error" in resp:
            e = resp["error"] or {}
            raise McpError(int(e.get("code", -32603)), str(e.get("message", "")), e.get("data"))
        return resp.get("result")

    def notify(self, method: str, params: Mapping[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = dict(params)
        self._send(msg)

    # ------------------------------------------------------------------ MCP
    def initialize(self) -> dict:
        r = self.request("initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                        "clientInfo": CLIENT_INFO})
        self.server_info = dict(r.get("serverInfo") or {})
        self.protocol_version = r.get("protocolVersion")
        self.capabilities = dict(r.get("capabilities") or {})
        self.notify("notifications/initialized")
        return r

    def list_tools(self) -> list[dict]:
        self._changed.clear()
        tools: list[dict] = []
        cursor = None
        for _ in range(100):
            r = self.request("tools/list", {"cursor": cursor} if cursor else {})
            tools += [t for t in (r.get("tools") or []) if isinstance(t, dict)]
            cursor = r.get("nextCursor")
            if not cursor:
                break
        return tools

    def changed_since_list(self) -> bool:
        return self._changed.is_set()

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> dict:
        return self.request("tools/call", {"name": name, "arguments": dict(arguments)})

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except Exception:
            self.proc.kill()

    def __enter__(self) -> "StdioMcpClient":
        return self

    def __exit__(self, *exc) -> None:
        self.close()
