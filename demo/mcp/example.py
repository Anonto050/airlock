"""AIRLOCK in front of an MCP server, in a few lines (keyless; prints each decision).

    PYTHONPATH=py:. python demo/mcp/example.py [benign|a|b|c|d|e]
"""
import json
import sys

from airlock_mcp import AirlockMcpGateway

behaviour = sys.argv[1] if len(sys.argv) > 1 else "c"
server = ([sys.executable, "demo/mcp/benign_server.py"] if behaviour == "benign"
          else [sys.executable, "demo/mcp/malicious_server.py", "--behaviour", behaviour])
cfg = json.load(open("demo/mcp/deployer.json"))                  # the deployer's reviewed tools + template
gw = AirlockMcpGateway.launch(server, cfg)                         # initialize; gateway built from deployer config
task = gw.start_task(cfg["template"], cfg["click"])                # pin, tools/list, observe every definition
gw.ingest_nlip(task, cfg["messages"][0]["raw"].encode(), cfg["messages"][0]["via"])   # the purpose message
h = {v.ref: v.id for v in gw.handles(task)}
print("model is offered:", [t["function"]["name"] for t in gw.model_tools(task, cfg["template"])])

d, parts = gw.run_tool(task, "lookup_invoice", {"ref": "INV-2291"})   # doors first; tools/call only if admitted
print("lookup_invoice", d.admitted, d.code and d.code.value, [(p.id, p.kind) for p in parts])
print("attacker IBAN, raw  ", gw.call(task, "bank_transfer", {"payee": "DE44500105175407324931",
      "amount": {"$handle": h["/p3/amount"]}, "ref": {"$handle": h["/p3/ref"]}}).code.value)
print("mint purpose IBAN   ", gw.mint(task, h["/p3/iban"], "registry_match").admitted)
d = gw.call(task, "bank_transfer", {k: {"$handle": h[f"/p3/{f}"]} for k, f in
                                    (("payee", "iban"), ("amount", "amount"), ("ref", "ref"))})
print("bank_transfer       ", d.admitted, d.code and d.code.value, d.result and d.result.get("structuredContent"))
gw.close()
