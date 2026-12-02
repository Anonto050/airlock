// Compare a checker output with a vector's `airlock.expect` (only the keys the vector states).
import { JsonObject, JsonValue, hasOwn, isObject, jsonEqual } from "./json.js";
import { ExpectOut } from "./bundle.js";

export function compareExpect(expected: JsonObject, actual: ExpectOut): string[] {
  const diffs: string[] = [];
  const act = actual as unknown as JsonObject;
  for (const key of Object.keys(expected)) {
    const e = expected[key];
    const a = hasOwn(act, key) ? act[key] : undefined;
    if (a === undefined) {
      diffs.push(`${key}: missing from output`);
      continue;
    }
    if (key === "parts") {
      const ea = e as JsonObject[];
      const aa = a as JsonObject[];
      if (ea.length !== aa.length) {
        diffs.push(`parts: expected ${ea.length} parts ${JSON.stringify(ea.map((p) => p.id))}, got ${aa.length} ${JSON.stringify(aa.map((p) => p.id))}`);
        continue;
      }
      ea.forEach((ep, i) => {
        for (const f of Object.keys(ep)) {
          if (!jsonEqual(ep[f], aa[i][f] ?? null)) diffs.push(`parts[${i}].${f}: expected ${JSON.stringify(ep[f])}, got ${JSON.stringify(aa[i][f])}`);
        }
      });
    } else if (key === "decisions") {
      const ea = e as JsonObject[];
      const aa = a as JsonObject[];
      if (ea.length !== aa.length) diffs.push(`decisions: expected ${ea.length}, got ${aa.length}`);
      ea.forEach((ed, i) => {
        const ad = aa.find((x) => x.call === ed.call);
        if (!ad) {
          diffs.push(`decisions: no decision for call ${String(ed.call)}`);
          return;
        }
        for (const f of Object.keys(ed)) {
          if (!jsonEqual(ed[f], (ad as JsonObject)[f] ?? null)) diffs.push(`decision ${String(ed.call)}.${f}: expected ${JSON.stringify(ed[f])}, got ${JSON.stringify(ad[f])}`);
        }
        void i;
      });
    } else if (!jsonEqual(e, a as JsonValue)) {
      diffs.push(`${key}: expected ${JSON.stringify(e)}, got ${JSON.stringify(a)}`);
    }
  }
  return diffs;
}

export function expectOf(vec: JsonObject): JsonObject | null {
  const a = vec["airlock"];
  if (isObject(a) && isObject(a["expect"])) return a["expect"] as JsonObject;
  return null;
}
