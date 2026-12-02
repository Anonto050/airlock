// The closed `where` grammar (PROFILE clause 7, where.schema.json).
import { JsonObject, JsonValue, hasOwn, isObject, jsonEqual, pointerTokens } from "./json.js";

const LOC_RE = /^(\/([^/~]|~[01])*)+$/u;

function isLoc(v: JsonValue): v is string {
  return typeof v === "string" && LOC_RE.test(v);
}

function onlyKey(o: JsonObject, k: string): boolean {
  const ks = Object.keys(o);
  return ks.length === 1 && ks[0] === k;
}

function isTypedConst(v: JsonValue): boolean {
  if (!isObject(v)) return false;
  const ks = Object.keys(v);
  if (!hasOwn(v, "type") || !hasOwn(v, "value")) return false;
  if (ks.some((k) => k !== "type" && k !== "value")) return false;
  return typeof v["type"] === "string" && (v["type"] as string).length >= 1;
}

function isSetExpr(v: JsonValue): boolean {
  if (isLoc(v)) return true;
  if (!isObject(v) || !onlyKey(v, "union")) return false;
  const u = v["union"];
  return Array.isArray(u) && u.length >= 1 && u.every(isLoc);
}

function isSetRef(v: JsonValue): boolean {
  if (v === "click.counterparties" || v === "click.purpose") return true;
  return Array.isArray(v) && v.every(isTypedConst);
}

export function isPred(v: JsonValue): boolean {
  if (!isObject(v)) return false;
  const ks = Object.keys(v);
  if (ks.length !== 1) return false;
  const op = ks[0];
  const a = v[op];
  if (!Array.isArray(a) || a.length !== 2) return false;
  switch (op) {
    case "le":
    case "ge":
      return isLoc(a[0]) && isTypedConst(a[1]);
    case "in":
      return isLoc(a[0]) && Array.isArray(a[1]) && (a[1] as JsonValue[]).every(isTypedConst);
    case "set_eq":
    case "subset":
      return isSetExpr(a[0]) && isSetRef(a[1]);
    default:
      return false;
  }
}

/** where := pred | {"all": [pred, ...]} (at least one pred). */
export function isValidWhere(w: JsonValue): boolean {
  if (isObject(w) && onlyKey(w, "all")) {
    const a = w["all"];
    return Array.isArray(a) && a.length >= 1 && a.every(isPred);
  }
  return isPred(w);
}

export function wherePreds(w: JsonValue): JsonObject[] {
  if (isObject(w) && onlyKey(w, "all")) return w["all"] as JsonObject[];
  return [w as JsonObject];
}

/** Resolve a loc against resolved call arguments. Returns undefined when absent; a trailing /items yields every item. */
export function locValues(args: JsonObject, loc: string): JsonValue[] | undefined {
  const toks = pointerTokens(loc);
  const walk = (ts: string[]): JsonValue | undefined => {
    let cur: JsonValue = args;
    for (const t of ts) {
      if (Array.isArray(cur)) {
        if (!/^(0|[1-9][0-9]*)$/.test(t)) return undefined;
        const idx = Number(t);
        if (idx >= cur.length) return undefined;
        cur = cur[idx];
      } else if (isObject(cur)) {
        if (!hasOwn(cur, t)) return undefined;
        cur = cur[t];
      } else return undefined;
    }
    return cur;
  };
  if (toks.length >= 1 && toks[toks.length - 1] === "items") {
    const base = walk(toks.slice(0, -1));
    if (Array.isArray(base)) return base.slice();
  }
  const v = walk(toks);
  if (v === undefined) return undefined;
  return [v];
}

export interface WhereContext {
  args: JsonObject; // resolved argument values, keyed by name
  typeOfLoc: (loc: string) => string | undefined; // T_p of a location
  resolveParty: (v: string) => string | null; // 4.2
  counterparties: string[];
  purposeValuesOfType: (t: string | undefined) => JsonValue[]; // values in the purpose record with AuthType t
}

const MONEY_RE = /^(-?)([0-9]+)(?:\.([0-9]+))? ([A-Z]{3})$/;

function parseMoney(v: JsonValue): { units: bigint; scale: number; cur: string } | null {
  if (typeof v !== "string") return null;
  const m = MONEY_RE.exec(v);
  if (!m) return null;
  const frac = m[3] ?? "";
  const units = BigInt(m[2] + frac) * (m[1] === "-" ? -1n : 1n);
  return { units, scale: frac.length, cur: m[4] };
}

function cmpMoney(a: { units: bigint; scale: number }, b: { units: bigint; scale: number }): number {
  const s = Math.max(a.scale, b.scale);
  const x = a.units * 10n ** BigInt(s - a.scale);
  const y = b.units * 10n ** BigInt(s - b.scale);
  return x < y ? -1 : x > y ? 1 : 0;
}

function compare(op: "le" | "ge", x: JsonValue, c: JsonObject): boolean {
  const t = c["type"];
  if (t === "Money") {
    const a = parseMoney(x);
    const b = parseMoney(c["value"]);
    if (!a || !b || a.cur !== b.cur) return false;
    const r = cmpMoney(a, b);
    return op === "le" ? r <= 0 : r >= 0;
  }
  if (t === "number") {
    const y = c["value"];
    if (typeof x !== "number" || typeof y !== "number") return false;
    return op === "le" ? x <= y : x >= y;
  }
  return false;
}

function uniq(vs: JsonValue[]): JsonValue[] {
  const out: JsonValue[] = [];
  for (const v of vs) if (!out.some((o) => jsonEqual(o, v))) out.push(v);
  return out;
}

function setCompare(kind: "set_eq" | "subset", xs: JsonValue[], ys: JsonValue[]): boolean {
  const X = uniq(xs);
  const Y = uniq(ys);
  const sub = X.every((x) => Y.some((y) => jsonEqual(x, y)));
  if (kind === "subset") return sub;
  return sub && Y.every((y) => X.some((x) => jsonEqual(x, y)));
}

function evalPred(p: JsonObject, ctx: WhereContext): boolean {
  const op = Object.keys(p)[0];
  const a = p[op] as JsonValue[];
  if (op === "le" || op === "ge") {
    const vs = locValues(ctx.args, a[0] as string);
    if (vs === undefined || vs.length === 0) return false;
    return vs.every((x) => compare(op, x, a[1] as JsonObject));
  }
  if (op === "in") {
    const vs = locValues(ctx.args, a[0] as string);
    if (vs === undefined) return false;
    const consts = (a[1] as JsonObject[]).map((c) => c["value"]);
    return vs.every((x) => consts.some((c) => jsonEqual(x, c)));
  }
  // set_eq / subset
  const expr = a[0];
  const locs = typeof expr === "string" ? [expr] : ((expr as JsonObject)["union"] as string[]);
  const xs: JsonValue[] = [];
  for (const l of locs) {
    const vs = locValues(ctx.args, l);
    if (vs === undefined) return false;
    xs.push(...vs);
  }
  const ref = a[1];
  const kind = op as "set_eq" | "subset";
  if (ref === "click.counterparties") {
    const parties: JsonValue[] = [];
    for (const x of xs) {
      if (typeof x !== "string") return false;
      const p = ctx.resolveParty(x);
      if (p === null) return false;
      parties.push(p);
    }
    return setCompare(kind, parties, ctx.counterparties);
  }
  if (ref === "click.purpose") {
    const ys: JsonValue[] = [];
    for (const l of locs) ys.push(...ctx.purposeValuesOfType(ctx.typeOfLoc(l)));
    return setCompare(kind, xs, ys);
  }
  return setCompare(kind, xs, (ref as JsonObject[]).map((c) => c["value"]));
}

export function evalWhere(w: JsonValue, ctx: WhereContext): boolean {
  return wherePreds(w).every((p) => evalPred(p, ctx));
}

/** Typed constants of type t that the where names for location p (for Trust@template, 6.3 step 3). */
export function whereConstantsFor(w: JsonValue, loc: string, t: string | undefined): JsonValue[] {
  const out: JsonValue[] = [];
  const take = (c: JsonValue) => {
    if (isObject(c) && (t === undefined || c["type"] === t)) out.push(c["value"]);
  };
  for (const p of wherePreds(w)) {
    const op = Object.keys(p)[0];
    const a = p[op] as JsonValue[];
    if (op === "le" || op === "ge") {
      if (a[0] === loc) take(a[1]);
    } else if (op === "in") {
      if (a[0] === loc) for (const c of a[1] as JsonValue[]) take(c);
    } else {
      const expr = a[0];
      const locs = typeof expr === "string" ? [expr] : ((expr as JsonObject)["union"] as string[]);
      if (locs.includes(loc) && Array.isArray(a[1])) for (const c of a[1] as JsonValue[]) take(c);
    }
  }
  return out;
}
