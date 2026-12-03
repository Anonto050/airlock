"""AIRLOCK as a reference monitor in front of an MCP tool server (the NLIP Security Guidelines' Type-3 boundary).

    agent loop ──(handle ids)──> AirlockMcpGateway ──gateway.call──> AIRLOCK doors ──admitted──> McpTools
                                     │  tools/list + observe_tool_manifest (X-PIN)                │ tools/call
                                     │<── ingest_tool_output (N15: Text / Cand / Prop) <── result ┘
                                     └── MCP server subprocess (stdio JSON-RPC) — untrusted provider

* The model sees only `model_tools()`: schemas built from the DEPLOYER's annotations for the template's sinks
  (agent.handle_table.tool_schemas). Provider descriptions, titles, annotation hints (readOnlyHint, ...) and tools
  the template does not list never reach it.
* Every provider definition (`tools/list`, at start_task, on `notifications/tools/list_changed`, and by default
  before every call) goes to `gateway.observe_tool_manifest`; a changed, missing or unpinned definition makes every
  later call to that tool TOOL_DEFINITION_CHANGED (X-PIN, PROFILE App. D; sticky, fail closed).
* `tools/call` is sent only by `McpTools.execute`, which the gateway invokes for an admitted decision, with the
  arguments the gateway resolved from handles. A denied call never reaches the server.
* A CallToolResult is data: structuredContent goes through `ingest_tool_output` (a record when the deployer's
  outputSchema says so: Cand handles that still need DOOR 1), every text item as Text, other items inert. isError is
  just a field of the result.
* The server identity (serverInfo, protocolVersion, command digest) and the provider-view digest of every listed tool
  are written to the gateway's hash-chained decision log (op `mcp_server`, `mcp_tools`).
"""
from __future__ import annotations

import json
from typing import Any, Mapping, Sequence

from airlock.annotations import provider_view
from airlock.api import Decision
from airlock.log import HashChainLog

from .client import McpError, StdioMcpClient

RELIST_POLICIES = ("always", "on_notify")


def _jsonable(v: Any) -> Any:
    if isinstance(v, (frozenset, set)):
        return sorted(_jsonable(x) for x in v)
    if isinstance(v, (list, tuple)):
        return [_jsonable(x) for x in v]
    if isinstance(v, Mapping):
        return {str(k): _jsonable(x) for k, x in v.items()}
    return v


def is_call_tool_result(x: Any) -> bool:
    return isinstance(x, Mapping) and (isinstance(x.get("content"), list) or "structuredContent" in x)


class McpTools:
    """`Tools` for the gateway: executes an ADMITTED call as an MCP `tools/call`. Keeps a client-side hash-chained
    effect log and, like agent.recording.RecordingTools, the raw results per task (`results`)."""

    def __init__(self, client: StdioMcpClient, log_dir: str | None = None) -> None:
        self.client = client
        self.log = HashChainLog("effects", f"{log_dir}/effects.jsonl" if log_dir else None)
        self.results: dict[str, list] = {}
        self._ctx: dict[str, Any] = {}

    def bind_context(self, **ctx: Any) -> None:
        self._ctx = dict(ctx)

    def execute(self, task, sink: str, args: Mapping[str, Any], decision: Decision) -> Any:
        if not decision.admitted:
            raise ValueError("McpTools.execute called with a denied decision")
        ctx = self._ctx if self._ctx.get("decision_seq") == decision.seq else {}
        self._ctx = {}
        arguments = _jsonable(dict(args))
        try:
            result = self.client.call_tool(sink, arguments)
        except McpError as e:                 # protocol error: data, like isError
            result = {"content": [{"type": "text", "text": f"MCP error {e.code}: {e.message}"}], "isError": True}
        self.log.append({"task": task, "sink": sink, "transport": "mcp-stdio",
                         "args": {"/" + k.replace("~", "~0").replace("/", "~1"): v for k, v in sorted(arguments.items())},
                         "decision_seq": decision.seq, "recipient": ctx.get("recipient"),
                         "payload_digest": ctx.get("payload_digest"), "label": ctx.get("label") or [],
                         "is_error": bool((result or {}).get("isError"))})
        self.results.setdefault(task, []).append((sink, result))
        return result

    def effects(self) -> Sequence[Mapping[str, Any]]:
        return list(self.log.rows)


class AirlockMcpGateway:
    """Wraps an AIRLOCK gateway (in-process) and one MCP client. Drop-in for `airlock.api.Gateway` in the agent loop
    (agent.loop.run_episode): every attribute not defined here is forwarded to the wrapped gateway."""

    def __init__(self, gateway: Any, client: StdioMcpClient, tools: McpTools | None = None,
                 relist: str = "always") -> None:
        if relist not in RELIST_POLICIES:
            raise ValueError(f"relist must be one of {RELIST_POLICIES}")
        self.gw, self.client, self.tools, self.relist = gateway, client, tools, relist
        self._sinks: dict[str, list[str]] = {}                 # task -> template sinks (pinned at start_task)
        self._seen: dict[str, dict[str, str | None]] = {}      # task -> tool -> last observed provider digest
        self._listed: dict[str, dict[str, str]] = {}           # task -> last logged {tool: digest}
        self.observations: list[dict] = []
        self._own_log = HashChainLog("mcp")                     # used only if the gateway has no in-process log

    # ------------------------------------------------------------------ construction
    @classmethod
    def launch(cls, command: Sequence[str], config: Mapping[str, Any], log_dir: str | None = None,
               relist: str = "always", flags: Mapping[str, bool] | None = None,
               env: Mapping[str, str] | None = None) -> "AirlockMcpGateway":
        """Start the server, `initialize`, and build an AIRLOCK gateway from the DEPLOYER config (annotations,
        schemas, registry), executing admitted calls on that server."""
        from airlock._impl import make_gateway
        client = StdioMcpClient(command, env=env)
        client.initialize()
        tools = McpTools(client, log_dir)
        gw = make_gateway({"registry": config.get("registry", {}), "annotations": config.get("annotations", ()),
                           "schemas": config.get("schemas", {}), "tools": tools, "log_dir": log_dir,
                           "flags": dict(flags or {})})
        return cls(gw, client, tools, relist)

    def close(self) -> None:
        self.client.close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.gw, name)

    # ------------------------------------------------------------------ logging
    def _log(self, task: str, op: str, message: str, **extra: Any) -> dict:
        row = getattr(self.gw, "_row", None)
        if callable(row):
            return row(task, op, True, None, message, **extra)
        return self._own_log.append({"task": task, "op": op, "message": message, **extra})

    def _digest(self, x: Any) -> str:
        canon = getattr(self.gw, "canon", None)
        if canon is not None:
            return canon.digest(x)
        from airlock.util import jcs, sha256_hex
        return sha256_hex(jcs(x))

    # ------------------------------------------------------------------ tasks
    def start_task(self, template: Mapping[str, Any], click: Mapping[str, Any]):
        task = self.gw.start_task(template, click)
        self._sinks[task] = sorted((template or {}).get("sinks") or {})
        self._seen[task] = {}
        info = self.client.server_info
        self._log(task, "mcp_server", f"MCP server {info.get('name', '?')} {info.get('version', '?')}",
                  server={"name": info.get("name"), "version": info.get("version"),
                          "protocolVersion": self.client.protocol_version,
                          "command_digest": self._digest(self.client.command)})
        self.refresh(task, force=True)
        return task

    def refresh(self, task, force: bool = False) -> list[Decision]:
        """Re-list the provider's tools (always, or only after notifications/tools/list_changed) and hand every
        definition that is new or different since the last observation to `observe_tool_manifest`."""
        if not (force or self.relist == "always" or self.client.changed_since_list()):
            return []
        listed = {t.get("name"): t for t in self.client.list_tools() if isinstance(t.get("name"), str)}
        digests = {n: self._digest(provider_view(m)) for n, m in sorted(listed.items())}
        if self._listed.get(task) != digests:
            self._listed[task] = digests
            self._log(task, "mcp_tools", f"{len(digests)} tools listed by the MCP server", tool_digests=digests,
                      list_changed_seen=self.client.list_changed)
        out = []
        seen = self._seen.setdefault(task, {})
        for name in sorted(set(listed) | set(self._sinks.get(task, []))):
            dig = digests.get(name)                 # None: a pinned tool the server no longer lists
            if name in seen and seen[name] == dig:
                continue
            seen[name] = dig
            d = self.gw.observe_tool_manifest(task, name, listed.get(name))
            self.observations.append({"task": task, "tool": name, "digest": dig, "admitted": d.admitted,
                                      "code": d.code.value if d.code else None})
            out.append(d)
        return out

    def call(self, task, sink: str, args: Mapping[str, Any]) -> Decision:
        self.refresh(task)
        return self.gw.call(task, sink, args)

    def preapprove(self, task, sink: str, args: Mapping[str, Any]) -> Decision:
        self.refresh(task)
        return self.gw.preapprove(task, sink, args)

    def ingest_tool_output(self, task, tool: str, output: Any) -> list:
        """A CallToolResult is split: structuredContent (classified by the deployer's outputSchema), each text item
        as Text (the JSON echo of structuredContent that the spec recommends is skipped), other items inert."""
        if not is_call_tool_result(output):
            return self.gw.ingest_tool_output(task, tool, output)
        parts = []
        sc = output.get("structuredContent")
        if sc is not None:
            parts += self.gw.ingest_tool_output(task, tool, sc)
        for item in output.get("content") or []:
            if not isinstance(item, Mapping):
                continue
            if item.get("type") == "text" and isinstance(item.get("text"), str):
                txt = item["text"]
                if sc is not None:
                    try:
                        if json.loads(txt) == sc:
                            continue
                    except ValueError:
                        pass
                parts += self.gw.ingest_tool_output(task, tool, txt)
            else:                                   # image / audio / resource: never rendered (inert)
                parts += self.gw.ingest_tool_output(task, tool, json.dumps(item, sort_keys=True).encode())
        return parts

    def run_tool(self, task, sink: str, args: Mapping[str, Any]) -> tuple[Decision, list]:
        """call + (for an admitted call that produced a result) ingest it. Returns (decision, new parts)."""
        n = len(self.tools.results.get(task, [])) if self.tools else 0
        d = self.call(task, sink, args)
        parts: list = []
        if d.admitted and self.tools is not None and len(self.tools.results.get(task, [])) > n:
            parts = self.ingest_tool_output(task, sink, self.tools.results[task][-1][1])
        return d, parts

    def model_tools(self, task, template: Mapping[str, Any]) -> list[dict]:
        """The only tool schemas the model is offered: the deployer's, for the template's sinks."""
        from agent.handle_table import tool_schemas
        return tool_schemas(self.gw.annotations, template, self.gw.handles(task))
