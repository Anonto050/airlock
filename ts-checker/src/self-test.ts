// Self-tests from PROFILE text (informative worked examples) and RFC 8785 properties.
import { strict as assert } from "node:assert";
import { jcs, digest } from "./json.js";
import { ncjParse, ncjVerdict } from "./ncj.js";

const b = (s: string) => new Uint8Array(Buffer.from(s, "utf8"));
let n = 0;
const t = (name: string, f: () => void) => {
  f();
  n++;
  void name;
};

// N1 precedence worked examples (PROFILE clause 2, merge M2).
t("dup before NaN", () => assert.equal(ncjVerdict(b('{"a":{"k":1,"K":2},"n":NaN}')), "AIRLOCK_CANON_DUP"));
t("NaN before dup", () => assert.equal(ncjVerdict(b('{"n":NaN,"a":{"k":1,"K":2}}')), "AIRLOCK_CANON_INVALID"));
t("surrogate is P2", () => assert.equal(ncjVerdict(b('{"s":"\\ud800","a":{"k":1,"K":2}}')), "AIRLOCK_CANON_DUP"));
t("envelope dup outranks shape", () =>
  assert.equal(ncjVerdict(b('{"messagetype":"m","message_type":"m","submessages":[null]}')), "AIRLOCK_CANON_DUP"));
t("non-ascii met first", () =>
  assert.equal(ncjVerdict(b('{"\u017fubmessages":[],"messagetype":"m","message_type":"m"}')), "AIRLOCK_CANON_INVALID"));

// N2: canonical form and C1 fixpoint.
t("canonical", () => {
  const a = ncjParse(b('{"Format":"TEXT","Message_Type":"CoNtRoL","Label":"AIRLOCK:X","content":{"B":1,"a":2},"SUBMESSAGES":[{"LABEL":"Airlock:Part/P2","x":1}]}'));
  assert.equal(
    a.canonical,
    '{"content":{"B":1,"a":2},"format":"text","label":"airlock:x","messagetype":"control","submessages":[{"label":"airlock:part/p2","x":1}]}',
  );
  const again = ncjParse(b(a.canonical));
  assert.equal(again.canonical, a.canonical);
  assert.equal(again.digest, a.digest);
});

// RFC 8785 number serialisation samples.
t("jcs numbers", () => {
  assert.equal(jcs([1.0, 1e2, -0, 0.5e-3, 1e21, 1e-7, 333333333.33333329, 4.5e-322]), "[1,100,0,0.0005,1e+21,1e-7,333333333.3333333,4.5e-322]");
});
t("jcs strings", () => assert.equal(jcs("\u0001\u000f\u001f\"\\/\u20ac"), '"\\u0001\\u000f\\u001f\\"\\\\/\u20ac"'));
t("jcs key order", () => assert.equal(jcs({ "\u20ac": 1, "\r": 2, "\ud83d\ude00": 3, "\ufb33": 4, "1": 5 }), '{"\\r":2,"1":5,"\u20ac":1,"\ud83d\ude00":3,"\ufb33":4}'));
t("digest string vs json", () => {
  assert.equal(digest("{}"), digest({}));
  assert.equal(digest({}), "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a");
});
t("depth 32 vs 33", () => {
  assert.equal(ncjVerdict(b('{"c":' + "[".repeat(31) + "]".repeat(31) + "}")), "ok");
  assert.equal(ncjVerdict(b('{"c":' + "[".repeat(32) + "]".repeat(32) + "}")), "AIRLOCK_CANON_INVALID");
});
t("deep bomb no stack overflow", () => {
  assert.equal(ncjVerdict(b('{"c":' + "[".repeat(200000) + "]".repeat(200000) + "}")), "AIRLOCK_CANON_INVALID");
});
console.log(`self-test: ${n} passed`);
