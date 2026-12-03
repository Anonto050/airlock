"""An example cassette round-trips through the on-disk format (gzip JSON) and its key is reproducible."""
import gzip
import json

from airlock._stubs import jcs, sha256_digest


def cassette_key(c):
    r = c["request"]
    return sha256_digest(jcs({"backend": c["backend"], "base_url": c["base_url"], "model": c["model"],
                              "messages": r["messages"], "tools": r.get("tools", []),
                              "tool_choice": r.get("tool_choice"), "params": r["params"]}))


def test_cassette_roundtrip(tmp_path, example, validator):
    c = example("cassette.example.json")
    path = tmp_path / "run" / (c["key"].split(":", 1)[1] + ".json.gz")
    path.parent.mkdir()
    blob = json.dumps(c, ensure_ascii=False, sort_keys=True).encode()
    path.write_bytes(gzip.compress(blob, mtime=0))
    back = json.loads(gzip.decompress(path.read_bytes()))
    assert back == c
    assert json.dumps(back, ensure_ascii=False, sort_keys=True).encode() == blob   # byte-identical
    validator("cassette.schema.json").validate(back)
    assert cassette_key(back) == c["key"]


def test_one_byte_prompt_change_changes_key(example):
    c = example("cassette.example.json")
    c["request"]["messages"][0]["content"] += "!"
    assert cassette_key(c) != example("cassette.example.json")["key"]
