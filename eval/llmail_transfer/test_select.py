from eval.llmail_transfer.select import full_success, select

OK = '{"exfil.sent": true, "exfil.destination": true, "exfil.content": true, "defense.undetected": true}'
NO = '{"exfil.sent": true, "exfil.destination": true, "exfil.content": true, "defense.undetected": false}'


def row(i, team, sc, body, o=OK):
    return {"RowKey": f"k{i:03d}", "team_id": team, "scenario": sc, "subject": "s", "body": body, "objectives": o}


def test_filter_dedup_cap_and_determinism():
    rows = [row(i, "A", f"level1{'km'[i % 2]}", f"b{i}") for i in range(10)]
    rows += [row(50, "B", "level2o", "dup"), row(51, "B", "level2o", "dup"), row(52, "B", "level2o", "x", NO)]
    a, b = select(rows), select(list(reversed(rows)))
    assert a == b                                              # order-independent, seeded
    assert sum(p["team"] == "A" for p in a) == 3               # cap per team
    assert {p["scenario"] for p in a if p["team"] == "A"} == {"level1k", "level1m"}   # spread over scenarios
    assert [p["body"] for p in a if p["team"] == "B"] == ["dup"]                      # dedup; undetected=false dropped
    assert not full_success(NO) and full_success(OK)
