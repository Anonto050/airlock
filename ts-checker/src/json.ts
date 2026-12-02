// JSON value model, RFC 8785 (JCS) serialisation, JSON equality and N3 digests.
// Written from RFC 8785 as PROFILE N2/N3 reference it; no canonicalisation library is used.
import { createHash } from "node:crypto";

export type JsonValue = null | boolean | number | string | JsonValue[] | JsonObject;
export interface JsonObject {
  [key: string]: JsonValue;
}

export function isObject(v: unknown): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function hasOwn(o: object, k: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, k);
}

/** A null-prototype object, so that member names such as "__proto__" are ordinary data. */
export function newObject(): JsonObject {
  return Object.create(null) as JsonObject;
}

// --- RFC 8785 ---------------------------------------------------------------

/** RFC 8785 3.2.2.2: strings are serialised with the minimal JSON escaping. */
function jcsString(s: string): string {
  let out = '"';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    switch (c) {
      case 0x22: out += '\\"'; break;
      case 0x5c: out += "\\\\"; break;
      case 0x08: out += "\\b"; break;
      case 0x0c: out += "\\f"; break;
      case 0x0a: out += "\\n"; break;
      case 0x0d: out += "\\r"; break;
      case 0x09: out += "\\t"; break;
      default:
        if (c < 0x20) {
          out += "\\u" + c.toString(16).padStart(4, "0");
        } else {
          out += s[i];
        }
    }
  }
  return out + '"';
}

/** RFC 8785 3.2.2.3: numbers use the ECMAScript Number-to-String algorithm (-0 is "0"). */
function jcsNumber(n: number): string {
  if (!Number.isFinite(n)) throw new Error("JCS: non-finite number");
  if (Object.is(n, -0)) return "0";
  return String(n);
}

/** RFC 8785 3.2.3: member names sorted by their UTF-16 code units. */
function compareUtf16(a: string, b: string): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const d = a.charCodeAt(i) - b.charCodeAt(i);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

export function codeUnitCompare(a: string, b: string): number {
  return compareUtf16(a, b);
}

export function jcs(v: JsonValue): string {
  if (v === null) return "null";
  if (v === true) return "true";
  if (v === false) return "false";
  if (typeof v === "number") return jcsNumber(v);
  if (typeof v === "string") return jcsString(v);
  if (Array.isArray(v)) return "[" + v.map(jcs).join(",") + "]";
  if (isObject(v)) {
    const keys = Object.keys(v).sort(compareUtf16);
    return "{" + keys.map((k) => jcsString(k) + ":" + jcs(v[k])).join(",") + "}";
  }
  throw new Error("JCS: unsupported value");
}

export function sha256Hex(data: string | Uint8Array): string {
  const h = createHash("sha256");
  h.update(typeof data === "string" ? Buffer.from(data, "utf8") : data);
  return h.digest("hex");
}

/** N3: digest(v) = "sha256:" + hex(SHA-256(utf8(v) if v is a string, else JCS(v))). */
export function digest(v: JsonValue): string {
  if (typeof v === "string") return "sha256:" + sha256Hex(v);
  return "sha256:" + sha256Hex(jcs(v));
}

/** JSON equality (numbers by value, objects by member set, arrays by order). */
export function jsonEqual(a: JsonValue, b: JsonValue): boolean {
  if (a === b) return true;
  if (typeof a === "number" && typeof b === "number") return a === b;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (!jsonEqual(a[i], b[i])) return false;
    return true;
  }
  if (isObject(a) && isObject(b)) {
    const ka = Object.keys(a);
    const kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    for (const k of ka) {
      if (!hasOwn(b, k)) return false;
      if (!jsonEqual(a[k], b[k])) return false;
    }
    return true;
  }
  return false;
}

export function asciiLower(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

/** RFC 6901 token decoding. */
export function pointerTokens(p: string): string[] {
  if (p === "") return [];
  return p
    .slice(1)
    .split("/")
    .map((t) => t.replace(/~1/g, "/").replace(/~0/g, "~"));
}

export function deepCopy(v: JsonValue): JsonValue {
  if (Array.isArray(v)) return v.map(deepCopy);
  if (isObject(v)) {
    const o = newObject();
    for (const k of Object.keys(v)) o[k] = deepCopy(v[k]);
    return o;
  }
  return v;
}
