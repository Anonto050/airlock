// NCJ (PROFILE clause 2): N1 strict parse with the M2 precedence order, N2 canonical form, N3 digest.
import { JsonObject, JsonValue, asciiLower, digest, isObject, jcs, newObject } from "./json.js";

export type NcjCode = "AIRLOCK_CANON_DUP" | "AIRLOCK_CANON_INVALID";

export class NcjReject extends Error {
  constructor(public code: NcjCode, public detail: string) {
    super(`${code}: ${detail}`);
  }
}

export interface NcjAccepted {
  /** The canonical message value (N2). */
  value: JsonObject;
  /** The canonical bytes as a string: JCS of the canonical value. */
  canonical: string;
  /** digest(canonical message) (N3). */
  digest: string;
}

export const DEFAULT_BYTE_CAP = 1024 * 1024; // N1.4: 1 MiB
const MAX_DEPTH = 32; // N1.4
const MAX_SUBMESSAGES = 256; // N1.4
const MAX_SAFE = 2n ** 53n - 1n;

const invalid = (d: string) => new NcjReject("AIRLOCK_CANON_INVALID", d);
const dup = (d: string) => new NcjReject("AIRLOCK_CANON_DUP", d);

function isWs(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
}

function hasLoneSurrogate(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const n = i + 1 < s.length ? s.charCodeAt(i + 1) : -1;
      if (n >= 0xdc00 && n <= 0xdfff) {
        i++;
        continue;
      }
      return true;
    }
    if (c >= 0xdc00 && c <= 0xdfff) return true;
  }
  return false;
}

type Frame =
  | { kind: "obj"; members: [string, JsonValue][]; key: string | null }
  | { kind: "arr"; items: JsonValue[] };

interface ParseOutcome {
  value: JsonValue;
  maxDepth: number;
  loneSurrogate: boolean;
}

const NUMBER_RE = /-?(?:0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/y;

/** P1: one left-to-right pass. Lexical/number errors at the point met; duplicates and $ref on object close. */
function parseText(s: string): ParseOutcome {
  let i = 0;
  const n = s.length;
  let maxDepth = 0;
  let loneSurrogate = false;
  const stack: Frame[] = [];

  const skipWs = () => {
    while (i < n && isWs(s.charCodeAt(i))) i++;
  };

  const readString = (): string => {
    // s[i] === '"'
    i++;
    let out = "";
    let start = i;
    for (;;) {
      if (i >= n) throw invalid("unterminated string");
      const c = s.charCodeAt(i);
      if (c === 0x22) {
        out += s.slice(start, i);
        i++;
        break;
      }
      if (c < 0x20) throw invalid("raw control character in string");
      if (c === 0x5c) {
        out += s.slice(start, i);
        i++;
        if (i >= n) throw invalid("unterminated escape");
        const e = s[i];
        switch (e) {
          case '"': out += '"'; i++; break;
          case "\\": out += "\\"; i++; break;
          case "/": out += "/"; i++; break;
          case "b": out += "\b"; i++; break;
          case "f": out += "\f"; i++; break;
          case "n": out += "\n"; i++; break;
          case "r": out += "\r"; i++; break;
          case "t": out += "\t"; i++; break;
          case "u": {
            const hex = s.slice(i + 1, i + 5);
            if (!/^[0-9a-fA-F]{4}$/.test(hex)) throw invalid("bad \\u escape");
            out += String.fromCharCode(parseInt(hex, 16));
            i += 5;
            break;
          }
          default:
            throw invalid("bad escape");
        }
        start = i;
        continue;
      }
      i++;
    }
    if (hasLoneSurrogate(out)) loneSurrogate = true;
    return out;
  };

  const readNumber = (): number => {
    NUMBER_RE.lastIndex = i;
    const m = NUMBER_RE.exec(s);
    if (!m || m.index !== i) throw invalid("bad number");
    const lit = m[0];
    i += lit.length;
    const isIntLiteral = m[1] === undefined && m[2] === undefined;
    if (isIntLiteral) {
      const b = BigInt(lit);
      const abs = b < 0n ? -b : b;
      if (abs > MAX_SAFE) throw invalid("integer literal outside +-(2^53-1)");
    }
    const x = Number(lit);
    if (!Number.isFinite(x)) throw invalid("number overflows IEEE-754 double");
    if (Number.isInteger(x)) {
      const ax = Math.abs(x);
      if (ax > Number.MAX_SAFE_INTEGER && ax < 1e21) throw invalid("integer-valued number beyond 2^53-1");
    }
    return x;
  };

  const closeObject = (f: { members: [string, JsonValue][] }): JsonObject => {
    const seen = new Set<string>();
    const o = newObject();
    for (const [name, v] of f.members) {
      const low = asciiLower(name);
      if (seen.has(low)) throw dup(`duplicate member name ${JSON.stringify(name)}`);
      seen.add(low);
      if (low === "$ref" && !(typeof v === "string" && v.startsWith("#"))) {
        throw invalid("non-local $ref");
      }
      o[name] = v;
    }
    return o;
  };

  let result: JsonValue | undefined;
  let haveResult = false;

  // Deliver a completed value to the enclosing container (or the top level).
  const deliver = (v: JsonValue) => {
    if (stack.length === 0) {
      result = v;
      haveResult = true;
      return;
    }
    const top = stack[stack.length - 1];
    if (top.kind === "arr") top.items.push(v);
    else {
      top.members.push([top.key as string, v]);
      top.key = null;
    }
  };

  // State machine: after a value inside a container we expect ',' or the closer.
  skipWs();
  if (i >= n) throw invalid("empty input");

  // expectValue: parse one value start; containers push frames.
  const parseValueStart = (): boolean => {
    // returns true if a complete scalar/empty container was delivered
    skipWs();
    if (i >= n) throw invalid("unexpected end of input");
    const c = s[i];
    if (c === "{") {
      i++;
      stack.push({ kind: "obj", members: [], key: null });
      if (stack.length > maxDepth) maxDepth = stack.length;
      skipWs();
      if (s[i] === "}") {
        i++;
        const f = stack.pop() as { kind: "obj"; members: [string, JsonValue][] };
        deliver(closeObject(f));
        return true;
      }
      readKey();
      return false;
    }
    if (c === "[") {
      i++;
      stack.push({ kind: "arr", items: [] });
      if (stack.length > maxDepth) maxDepth = stack.length;
      skipWs();
      if (s[i] === "]") {
        i++;
        const f = stack.pop() as { kind: "arr"; items: JsonValue[] };
        deliver(f.items);
        return true;
      }
      return false;
    }
    if (c === '"') {
      deliver(readString());
      return true;
    }
    if (c === "-" || (c >= "0" && c <= "9")) {
      deliver(readNumber());
      return true;
    }
    if (s.startsWith("true", i)) {
      i += 4;
      deliver(true);
      return true;
    }
    if (s.startsWith("false", i)) {
      i += 5;
      deliver(false);
      return true;
    }
    if (s.startsWith("null", i)) {
      i += 4;
      deliver(null);
      return true;
    }
    throw invalid(`unexpected character at offset ${i}`);
  };

  const readKey = () => {
    skipWs();
    if (s[i] !== '"') throw invalid("expected member name");
    const k = readString();
    skipWs();
    if (s[i] !== ":") throw invalid("expected ':'");
    i++;
    (stack[stack.length - 1] as { key: string | null }).key = k;
  };

  // Main loop.
  let needValue = true;
  for (;;) {
    if (needValue) {
      const complete = parseValueStart();
      if (!complete) {
        // A container was opened (and a key read for objects): need its first value.
        needValue = true;
        continue;
      }
      needValue = false;
    }
    if (stack.length === 0) break;
    // After a value inside a container.
    skipWs();
    if (i >= n) throw invalid("unexpected end of input");
    const top = stack[stack.length - 1];
    const c = s[i];
    if (c === ",") {
      i++;
      if (top.kind === "obj") readKey();
      needValue = true;
      continue;
    }
    if (top.kind === "obj" && c === "}") {
      i++;
      stack.pop();
      deliver(closeObject(top));
      continue;
    }
    if (top.kind === "arr" && c === "]") {
      i++;
      stack.pop();
      deliver(top.items);
      continue;
    }
    throw invalid(`unexpected character at offset ${i}`);
  }
  skipWs();
  if (i !== n) throw invalid("trailing data after JSON text");
  if (!haveResult) throw invalid("no value");
  return { value: result as JsonValue, maxDepth, loneSurrogate };
}

function envelopeField(name: string): string {
  const low = asciiLower(name);
  return low === "message_type" ? "messagetype" : low;
}

function findMember(o: JsonObject, field: string): string | undefined {
  for (const k of Object.keys(o)) if (envelopeField(k) === field) return k;
  return undefined;
}

/** P3: envelope member names (non-ASCII -> INVALID; two names for one field -> DUP), in member order. */
function checkEnvelope(o: JsonObject): void {
  const seen = new Set<string>();
  for (const k of Object.keys(o)) {
    if (/[^\x00-\x7f]/.test(k)) throw invalid("non-ASCII envelope member name");
    const f = envelopeField(k);
    if (seen.has(f)) throw dup(`two names for envelope field ${f}`);
    seen.add(f);
  }
}

function canonicalEnvelope(o: JsonObject): JsonObject {
  const out = newObject();
  for (const k of Object.keys(o)) {
    const f = envelopeField(k);
    let v = o[k];
    if (f === "format" && typeof v === "string") v = asciiLower(v);
    if (f === "messagetype" && typeof v === "string" && asciiLower(v) === "control") v = "control";
    if (f === "label" && typeof v === "string" && asciiLower(v).startsWith("airlock:")) v = asciiLower(v);
    out[f] = v;
  }
  return out;
}

/** N1 + N2 + N3 over raw bytes. Throws NcjReject. */
export function ncjParse(bytes: Uint8Array, byteCap: number = DEFAULT_BYTE_CAP): NcjAccepted {
  // P0: bytes
  if (bytes.length > byteCap) throw invalid("input above the byte cap");
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw invalid("byte-order mark");
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw invalid("not strict UTF-8");
  }
  // P1
  const parsed = parseText(text);
  // P2
  if (parsed.maxDepth > MAX_DEPTH) throw invalid("nesting depth above 32");
  if (parsed.loneSurrogate) throw invalid("lone surrogate");
  // P3
  const top = parsed.value;
  if (!isObject(top)) throw invalid("top-level value is not an object");
  checkEnvelope(top);
  const subKey = findMember(top, "submessages");
  const subs = subKey === undefined ? undefined : top[subKey];
  if (Array.isArray(subs)) {
    for (const sm of subs) if (isObject(sm)) checkEnvelope(sm);
  }
  // P4
  if (subs !== undefined && subs !== null) {
    if (!Array.isArray(subs)) throw invalid("submessages is neither null nor an array");
    for (const sm of subs) if (!isObject(sm)) throw invalid("a submessage is not an object");
    if (subs.length > MAX_SUBMESSAGES) throw invalid("more than 256 submessages");
  }
  // N2
  const canon = canonicalEnvelope(top);
  if (Array.isArray(canon["submessages"])) {
    canon["submessages"] = (canon["submessages"] as JsonValue[]).map((sm) => canonicalEnvelope(sm as JsonObject));
  }
  const canonical = jcs(canon);
  return { value: canon, canonical, digest: digest(canon) };
}

export type NcjVerdict = "ok" | NcjCode;

export function ncjVerdict(bytes: Uint8Array): NcjVerdict {
  try {
    ncjParse(bytes);
    return "ok";
  } catch (e) {
    if (e instanceof NcjReject) return e.code;
    throw e;
  }
}
