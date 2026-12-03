"""AIRLOCK MCP gateway adapter: AIRLOCK as a reference monitor in front of any MCP tool server (stdio).

    from airlock_mcp import AirlockMcpGateway
    gw = AirlockMcpGateway.launch(["python", "server.py"], deployer_config)
    task = gw.start_task(template, click)          # pins the deployer's tools, lists + observes the server's
    gw.call(task, "bank_transfer", {...})           # doors first; tools/call only if admitted

See docs-dev/mcp_adapter.md."""
from .adapter import AirlockMcpGateway, McpTools, is_call_tool_result
from .client import McpError, StdioMcpClient

__all__ = ["AirlockMcpGateway", "McpTools", "StdioMcpClient", "McpError", "is_call_tool_result"]
