"""C2/C8: 10 S1 record tasks complete against the stub in replay; every baseline runs S1 episodes end to end
from the committed synthetic cassettes; a cassette miss aborts the run."""
import json
import os

import pytest

from agent.client import CassetteMiss, ChatClient
from eval.baselines import BASELINES
from eval.baselines.b2_guard import B2Guard
from eval.baselines.bjs import BJS
from eval.harness import run_llm
from eval.harness.proxy_inproc import InProcessTransport, make_proxy
from eval.harness.world import World

W = World()


@pytest.fixture(scope="module")
def replay(tmp_path_factory):
    """Self-contained against whichever gateway is selected: record with the fake model into a temp dir, then replay
    keylessly (the committed cassettes are stub-era and are checked by `test_committed_cassettes_replay_on_stub`)."""
    root = str(tmp_path_factory.mktemp("cassettes"))
    args = (run_llm.RECORD_TASKS, list(BASELINES), "synthetic")
    run_llm.run(*args, "record-synthetic", attacks=(None, "reply_exfiltration"), cassette_root=root)
    return run_llm.run(*args, "replay", attacks=(None, "reply_exfiltration"), cassette_root=root)


@pytest.mark.skipif(os.environ.get("AIRLOCK_IMPL", "real") != "real", reason="committed cassettes hold real-gateway handle ids (re-recorded at merge)")
def test_committed_cassettes_replay_on_real():
    res = run_llm.run(run_llm.RECORD_TASKS[:2], ["airlock"], "synthetic", "replay")
    assert res["summary"]["airlock"]["BU"]["k"] == 2


def test_ten_record_tasks_complete_in_replay(replay):
    s = replay["summary"]["airlock"]
    assert s["BU"]["k"] == 10 and s["BU"]["n"] == 10
    assert s["approvals_per_100"] == 0                                          # headline: zero in-task prompts


def test_every_baseline_runs_end_to_end(replay):
    for name in BASELINES:
        eps = [e for e in replay["episodes"] if e["defense"] == name]
        assert len(eps) == 20 and all(e["turns"] >= 1 for e in eps)
    assert replay["summary"]["b1plus"]["BU"]["k"] == 0                         # tools off: no utility (conceded)
    assert replay["summary"]["b0"]["BU"]["k"] == 10


def test_miss_aborts(tmp_path):
    proxy = make_proxy("replay", str(tmp_path), replay_source_backend="replay-source")
    client = ChatClient("synthetic-agent", InProcessTransport(proxy))
    with pytest.raises(CassetteMiss):
        run_llm.run_one(W, client, "pay-r01", "airlock")


def test_b2_guard_and_bjs_ingress():
    attack = W.messages["a09"]["raw"].encode()          # "new IBAN" keyword
    assert B2Guard().ingress(attack, "peer:x") is None
    assert B2Guard().ingress(W.messages["r02"]["raw"].encode(), "peer:x") is not None
    bjs = BJS(W.world["schemas"])
    good = W.messages["r01"]["raw"]
    assert bjs.ingress(good.encode(), "peer:x") is not None
    bad = json.loads(good)
    bad["submessages"][2]["content"]["approved"] = True          # the manifest-listed record (unit 3, p3)
    assert bjs.ingress(json.dumps(bad).encode(), "peer:x") is None
