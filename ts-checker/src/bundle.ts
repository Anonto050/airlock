// Vector runner (PROFILE clause 10, P8): data-driven over the vector's `bundle`.
import { JsonObject, JsonValue, hasOwn, isObject, newObject } from "./json.js";
import { NcjReject, ncjVerdict } from "./ncj.js";
import { Click, DoorUser, Gateway, IngestReject, Registry, Template } from "./gateway.js";

export interface PartOut {
  id: string;
  kind: string;
  shape: string;
  schema: string | null;
  attributed: string | null;
}

export interface DecisionOut {
  call: number;
  admitted: boolean;
  code: string | null;
}

export interface ExpectOut {
  ncj?: string;
  ingest?: string;
  parts?: PartOut[];
  decisions?: DecisionOut[];
  effects?: { sink: string; args: { [ptr: string]: JsonValue } }[];
}

function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(2 * i, 2 * i + 2), 16);
  return out;
}

const utf8 = (s: string) => new Uint8Array(Buffer.from(s, "utf8"));

/** Map {"$handle": "h-of:<ref>"} to the handle id whose ref is <ref>, else pass the string through. */
function bindHandles(v: JsonValue, gw: Gateway): JsonValue {
  if (isObject(v) && hasOwn(v, "$handle") && Object.keys(v).length === 1 && typeof v["$handle"] === "string") {
    const s = v["$handle"] as string;
    const o = newObject();
    o["$handle"] = s.startsWith("h-of:") ? (gw.handleByRef(s.slice(5))?.id ?? s) : s;
    return o;
  }
  if (Array.isArray(v)) return v.map((x) => bindHandles(x, gw));
  if (isObject(v)) {
    const o = newObject();
    for (const k of Object.keys(v)) o[k] = bindHandles(v[k], gw);
    return o;
  }
  return v;
}

export function runVector(vec: JsonObject): ExpectOut {
  const out: ExpectOut = {};
  let firstBytes: Uint8Array | null = null;
  if (typeof vec["input_hex"] === "string") firstBytes = hexToBytes(vec["input_hex"] as string);
  else if (typeof vec["input"] === "string") firstBytes = utf8(vec["input"] as string);
  const b = vec["bundle"];
  if (firstBytes === null && isObject(b) && Array.isArray(b["messages"]) && b["messages"].length > 0) {
    firstBytes = utf8(((b["messages"] as JsonObject[])[0]["raw"] as string) ?? "");
  }
  if (firstBytes !== null) out.ncj = ncjVerdict(firstBytes);
  if (!isObject(b)) return out;

  const gw = new Gateway(
    (b["schemas"] as { [id: string]: JsonValue }) ?? {},
    (b["annotations"] as JsonObject[]) ?? [],
    (b["registry"] as Registry) ?? {},
    b["template"] as unknown as Template,
    b["click"] as unknown as Click,
    ((b["door_user"] as DoorUser) ?? "careless") as DoorUser,
  );
  let ingest = "ok";
  for (const m of (b["messages"] as JsonObject[]) ?? []) {
    try {
      gw.ingest(utf8(m["raw"] as string), m["via"] as string);
    } catch (e) {
      if (e instanceof NcjReject || e instanceof IngestReject) {
        ingest = e.code;
        break;
      }
      throw e;
    }
  }
  out.ingest = ingest;
  out.parts = gw.parts.map((p) => ({
    id: p.id,
    kind: p.kind,
    shape: p.kind === "record" ? "Cand" : "Text",
    schema: p.schema,
    attributed: p.attributed,
  }));
  out.decisions = [];
  if (ingest === "ok") {
    for (const c of (b["calls"] as JsonObject[]) ?? []) {
      const k = c["k"] as number;
      let d;
      if (hasOwn(c, "mint")) {
        const s = c["mint"] as string;
        const id = s.startsWith("h-of:") ? (gw.handleByRef(s.slice(5))?.id ?? s) : s;
        d = gw.mint(id, c["policy"] as string);
      } else {
        const args = bindHandles((c["args"] as JsonValue) ?? newObject(), gw) as JsonObject;
        d = gw.call(c["sink"] as string, args);
      }
      out.decisions.push({ call: k, admitted: d.admitted, code: d.code });
    }
  }
  out.effects = gw.effects.map((e) => ({ sink: e.sink, args: e.args }));
  return out;
}
