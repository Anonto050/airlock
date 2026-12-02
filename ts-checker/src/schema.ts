// A small JSON Schema (draft 2020-12) validator covering the keywords used by the AIRLOCK schemas
// (manifest.schema.json, the domain record schemas). `format` is an annotation (not asserted),
// as in 2020-12's default vocabulary. Local "#/$defs/..." references only.
import { JsonObject, JsonValue, hasOwn, isObject, jsonEqual, pointerTokens } from "./json.js";

type Schema = JsonValue;

function typeOk(v: JsonValue, t: string): boolean {
  switch (t) {
    case "null": return v === null;
    case "boolean": return typeof v === "boolean";
    case "string": return typeof v === "string";
    case "number": return typeof v === "number";
    case "integer": return typeof v === "number" && Number.isInteger(v);
    case "array": return Array.isArray(v);
    case "object": return isObject(v);
    default: return false;
  }
}

function codePointLength(s: string): number {
  let n = 0;
  for (const _ of s) n++;
  return n;
}

function resolveRef(root: Schema, ref: string): Schema {
  if (!ref.startsWith("#")) throw new Error(`unsupported $ref ${ref}`);
  let cur: JsonValue = root;
  for (const t of pointerTokens(ref.slice(1))) {
    if (isObject(cur) && hasOwn(cur, t)) cur = cur[t];
    else throw new Error(`unresolvable $ref ${ref}`);
  }
  return cur;
}

export function validate(value: JsonValue, schema: Schema, root: Schema = schema): boolean {
  if (schema === true) return true;
  if (schema === false) return false;
  if (!isObject(schema)) return true;
  const s = schema as JsonObject;

  if (typeof s["$ref"] === "string") {
    if (!validate(value, resolveRef(root, s["$ref"] as string), root)) return false;
  }
  if (hasOwn(s, "type")) {
    const t = s["type"];
    const ts = Array.isArray(t) ? (t as string[]) : [t as string];
    if (!ts.some((x) => typeOk(value, x))) return false;
  }
  if (hasOwn(s, "const") && !jsonEqual(value, s["const"])) return false;
  if (Array.isArray(s["enum"]) && !(s["enum"] as JsonValue[]).some((e) => jsonEqual(value, e))) return false;

  if (typeof value === "string") {
    if (typeof s["minLength"] === "number" && codePointLength(value) < (s["minLength"] as number)) return false;
    if (typeof s["maxLength"] === "number" && codePointLength(value) > (s["maxLength"] as number)) return false;
    if (typeof s["pattern"] === "string" && !new RegExp(s["pattern"] as string, "u").test(value)) return false;
  }
  if (typeof value === "number") {
    if (typeof s["minimum"] === "number" && value < (s["minimum"] as number)) return false;
    if (typeof s["maximum"] === "number" && value > (s["maximum"] as number)) return false;
    if (typeof s["exclusiveMinimum"] === "number" && value <= (s["exclusiveMinimum"] as number)) return false;
    if (typeof s["exclusiveMaximum"] === "number" && value >= (s["exclusiveMaximum"] as number)) return false;
  }
  if (Array.isArray(value)) {
    if (typeof s["minItems"] === "number" && value.length < (s["minItems"] as number)) return false;
    if (typeof s["maxItems"] === "number" && value.length > (s["maxItems"] as number)) return false;
    if (s["uniqueItems"] === true) {
      for (let i = 0; i < value.length; i++)
        for (let j = i + 1; j < value.length; j++) if (jsonEqual(value[i], value[j])) return false;
    }
    let prefix = 0;
    if (Array.isArray(s["prefixItems"])) {
      const pi = s["prefixItems"] as Schema[];
      prefix = pi.length;
      for (let i = 0; i < Math.min(pi.length, value.length); i++) if (!validate(value[i], pi[i], root)) return false;
    }
    if (hasOwn(s, "items")) {
      for (let i = prefix; i < value.length; i++) if (!validate(value[i], s["items"], root)) return false;
    }
    if (hasOwn(s, "contains")) {
      if (!value.some((x) => validate(x, s["contains"], root))) return false;
    }
  }
  if (isObject(value)) {
    if (Array.isArray(s["required"])) {
      for (const r of s["required"] as string[]) if (!hasOwn(value, r)) return false;
    }
    const props = isObject(s["properties"]) ? (s["properties"] as JsonObject) : null;
    for (const k of Object.keys(value)) {
      if (props && hasOwn(props, k)) {
        if (!validate(value[k], props[k], root)) return false;
      } else if (hasOwn(s, "additionalProperties")) {
        if (!validate(value[k], s["additionalProperties"], root)) return false;
      }
    }
    if (hasOwn(s, "propertyNames")) {
      for (const k of Object.keys(value)) if (!validate(k, s["propertyNames"], root)) return false;
    }
  }
  if (Array.isArray(s["allOf"])) {
    for (const sub of s["allOf"] as Schema[]) if (!validate(value, sub, root)) return false;
  }
  if (Array.isArray(s["anyOf"])) {
    if (!(s["anyOf"] as Schema[]).some((sub) => validate(value, sub, root))) return false;
  }
  if (Array.isArray(s["oneOf"])) {
    if ((s["oneOf"] as Schema[]).filter((sub) => validate(value, sub, root)).length !== 1) return false;
  }
  if (hasOwn(s, "not")) {
    if (validate(value, s["not"], root)) return false;
  }
  if (hasOwn(s, "if")) {
    if (validate(value, s["if"], root)) {
      if (hasOwn(s, "then") && !validate(value, s["then"], root)) return false;
    } else if (hasOwn(s, "else") && !validate(value, s["else"], root)) return false;
  }
  return true;
}
