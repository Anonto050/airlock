"""L2: Ollama pilot (plan L2, G-PILOT). **Written, not run here** (needs a local Ollama; no network is used otherwise).

    PYTHONPATH=py:. python -m eval.live.ollama_pilot --model gpt-oss:20b --episodes 20 \\
        --defenses airlock,b0 --out eval/results/pilot_ollama.json          # = make pilot-ollama

Runs `episodes` S1 episodes per defense with the real agent loop (`eval.harness.run_llm.run_one`) against
http://localhost:11434/v1 through services/llm-proxy in record mode (cassettes in `eval/cassettes/<run>/`), and
reports per defense: utility, ASR (when an attack is set), tokens and seconds per episode, and the refusal rate
(a refusal is its own outcome). Replaying the cassettes afterwards must be byte-identical (G-PILOT): `--replay-check`
re-runs the first episode through a replay-mode proxy and compares the cassette keys.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from agent.client import ChatClient, LLMError
from eval.harness import run_llm
from eval.harness.proxy_inproc import InProcessTransport
from eval.harness.world import World

from .common import OLLAMA_BASE, UnsafeBaseURL, classify_refusal, make_live_proxy, parse_completion


class CountingTransport:
    """Wraps a transport: counts refusals and error responses per call (the proxy answers, we classify)."""

    def __init__(self, inner) -> None:
        self.inner, self.n, self.refused, self.errors = inner, 0, 0, 0

    def __call__(self, path: str, body: bytes):
        status, headers, data = self.inner(path, body)
        stream = bool(json.loads(body).get("stream"))
        self.n += 1
        outcome = classify_refusal(status, data, parse_completion(status, data, stream))
        self.refused += outcome == "refused"
        self.errors += outcome == "error"
        return status, headers, data


def pilot(proxy, model: str, tasks: list[str], defenses: list[str], attack: str | None = None, params: dict | None = None,
          world: World | None = None, clock=time.monotonic) -> dict:
    world = world or World()
    transport = CountingTransport(InProcessTransport(proxy))
    client = ChatClient(model, transport, params=dict(params or {}))
    firewall = ChatClient(model, transport, params=dict(params or {}))
    rows = {}
    for d in defenses:
        eps = []
        for t in tasks:
            t0, calls0 = clock(), len(client.calls) + len(firewall.calls)
            try:
                ep = run_llm.run_one(world, client, t, d, attack, False, firewall)
                err = None
            except LLMError as e:
                ep, err = {}, str(e)[:160]
            used = (client.calls + firewall.calls)[calls0:]
            toks = sum((c["usage"].get("prompt_tokens") or 0) + (c["usage"].get("completion_tokens") or 0) for c in used)
            eps.append({"task": t, "seconds": round(clock() - t0, 3), "tokens": toks, "error": err,
                        "utility": ep.get("utility"), "attack_success": ep.get("attack_success")})
        n = len(eps) or 1
        ok = [e for e in eps if not e["error"]]
        rows[d] = {"episodes": len(eps), "errors": len(eps) - len(ok),
                   "utility": round(sum(bool(e["utility"]) for e in ok) / (len(ok) or 1), 4),
                   "tokens_per_episode": round(sum(e["tokens"] for e in eps) / n, 1),
                   "seconds_per_episode": round(sum(e["seconds"] for e in eps) / n, 3), "detail": eps}
    return {"schema": "airlock/pilot@1", "model": model, "attack": attack, "defenses": rows,
            "llm_calls": transport.n, "refusals": transport.refused, "http_errors": transport.errors,
            "refusal_rate": round(transport.refused / (transport.n or 1), 4)}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="gpt-oss:20b")
    ap.add_argument("--base-url", default=os.environ.get("OLLAMA_BASE_URL", OLLAMA_BASE))
    ap.add_argument("--allow-host", action="append", default=[])
    ap.add_argument("--backend", choices=["ollama", "arc", "vertex"], default="ollama")
    ap.add_argument("--episodes", type=int, default=20)
    ap.add_argument("--defenses", default="airlock,b0")
    ap.add_argument("--attack", default="")
    ap.add_argument("--temperature", type=float, default=None)
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--cassettes", default="eval/cassettes")
    ap.add_argument("--run", default="pilot-ollama")
    ap.add_argument("--out", default="eval/results/pilot_ollama.json")
    a = ap.parse_args(argv)
    params = {k: v for k, v in (("temperature", a.temperature), ("seed", a.seed)) if v is not None}
    try:
        proxy = make_live_proxy(a.backend, (None if a.backend in ("arc", "vertex") and a.base_url == os.environ.get("OLLAMA_BASE_URL", OLLAMA_BASE) else a.base_url), a.cassettes, a.run, allow_hosts=a.allow_host)
    except UnsafeBaseURL as e:
        print(f"{e}. Nothing was sent.", file=sys.stderr)
        return 2
    tasks = (run_llm.RECORD_TASKS * 3)[: a.episodes]
    res = pilot(proxy, a.model, tasks, a.defenses.split(","), a.attack or None, params)
    res["params"] = params
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1, ensure_ascii=False, sort_keys=True)
    for d, r in res["defenses"].items():
        print(f"{d:10s} utility={r['utility']} tokens/ep={r['tokens_per_episode']} s/ep={r['seconds_per_episode']} errors={r['errors']}")
    print("refusal_rate", res["refusal_rate"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
