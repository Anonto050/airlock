"""edge-course (B7): the course-framework NLIP server behind the AIRLOCK NCJ edge and SEs.

    PYTHONPATH=py:.:../third_party/uiuc/NLIP-security-extensions \
        python services/edge-course/app.py --config services/edge-course/airlock.example.json --port 8010

Pipeline: CanonMiddleware (N1–N2) -> course NLIPServer.process_exchange -> AirlockIngressSE (REPLACE:
classified, disarmed, handle table) -> agent `handle` -> AirlockEgressSE (N14, Unicode disarm, T-OUT).
The demo agent echoes the classified request, so a reviewer can see exactly what a model would receive.
The gateway's HTTP mirror (gateway-api.md §2) is mounted at /gateway.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
COURSE = os.path.join(HERE, "..", "..", "..", "third_party", "uiuc", "NLIP-security-extensions")


def build(config: dict[str, Any]) -> Any:
    if os.path.isdir(COURSE) and COURSE not in sys.path:
        sys.path.append(COURSE)
    from nlip_sdk.nlip_server.server import NLIPServer  # type: ignore

    from airlock import se
    from airlock.gateway import make_gateway
    from services.tools import make_tools
    from airlock.http import make_app
    from airlock.sdk import serve

    class EchoAgent(NLIPServer):
        async def handle(self, request: Any, session: Any) -> Any:
            return "received: " + json.dumps(request.to_dict(), ensure_ascii=False)[:4000]

    tools = make_tools(config.get("annotations", ()), config.get("log_dir"))
    gw = make_gateway({k: config[k] for k in ("registry", "annotations", "schemas", "log_dir") if k in config}
                      | {"tools": tools})
    se.bind(gw, config.get("template"), config.get("click"))
    server = EchoAgent("edge")
    app = serve(server)
    app.app.mount("/gateway", make_app(gw))
    return app


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default=os.path.join(HERE, "airlock.example.json"))
    ap.add_argument("--port", type=int, default=8010)
    a = ap.parse_args()
    with open(a.config, encoding="utf-8") as f:
        cfg = json.load(f)
    import uvicorn
    uvicorn.run(build(cfg), host="127.0.0.1", port=a.port)
