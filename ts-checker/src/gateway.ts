// Gateway (PROFILE clauses 3-9): ingest (N4-N11, N18, 4.3), DOOR 1 (T-MINT), T-CALL, T-OUT / DOOR 2.
import {
  JsonObject,
  JsonValue,
  asciiLower,
  codeUnitCompare,
  digest,
  hasOwn,
  isObject,
  jcs,
  jsonEqual,
  newObject,
} from "./json.js";
import { NcjReject, ncjParse } from "./ncj.js";
import { validate } from "./schema.js";
import { MANIFEST_SCHEMA } from "./manifest-schema.js";
import { evalWhere, isValidWhere, locValues, whereConstantsFor } from "./where.js";

export type Code =
  | "TT_VIOLATION"
  | "CROSS_RECORD"
  | "AMBIGUOUS_PURPOSE"
  | "REQUIRE_REGISTRY_UPDATE"
  | "REQUIRE_SHARE_DECLARATION"
  | "REQUIRE_DECLASSIFY"
  | "SINK_NOT_IN_TEMPLATE"
  | "USES_EXHAUSTED"
  | "WHERE_FAILED"
  | "UNKNOWN_HANDLE"
  | "DUPLICATE_ITEM"
  | "APPROVAL_BINDING_VOID"
  | "RATE_LIMITED"
  | "STICKY_DENY"
  | "AIRLOCK_CANON_DUP"
  | "AIRLOCK_CANON_INVALID"
  | "AIRLOCK_MANIFEST_MISMATCH"
  | "AIRLOCK_DOWNGRADE"
  | "AIRLOCK_CRIT_UNKNOWN"
  | "AIRLOCK_DO_NOT_FORWARD";

export class IngestReject extends Error {
  constructor(public code: Code, public detail: string) {
    super(`${code}: ${detail}`);
  }
}

export interface Decision {
  admitted: boolean;
  code: Code | null;
  message: string;
}

export type PartKind = "text" | "record" | "inert";

export interface Part {
  id: string;
  idx: number;
  label: string | null;
  kind: PartKind;
  schema: string | null;
  digest: string;
  via: string;
  msgId: string;
  attributed: string | null;
  content: JsonValue;
  dnf: boolean; // the message is marked do_not_forward
}

export interface Address {
  via: string;
  attributed: string | null;
  msg_id: string;
  part: string;
  path: string;
  digest: string;
}

export interface Handle {
  id: string;
  kind: "Cand" | "Trust";
  type: string;
  value: JsonValue;
  addr: Address | null;
  ref: string;
  mintedBy: null | "registry_match" | "confirm" | "literal";
  literalScope: null | "click" | "template";
  token: null | "fresh" | "consumed"; // N17 confirm token state
}

export interface Purpose {
  msg_id: string;
  part: string;
  digest: string;
}

export interface ShareEntry {
  sources: string[];
  to: string[];
}

export interface Template {
  template: string;
  principal?: string;
  requester?: string;
  counterparties?: string[];
  vendor?: string;
  sinks?: { [name: string]: { uses?: number; accept?: { [ptr: string]: string[] }; where?: JsonValue } };
  mint?: { [authType: string]: string[] };
  same_record?: string[][];
  share?: ShareEntry[];
  runtime_declassify?: boolean;
  rate_limit?: { per_peer_per_day?: number };
  ablation?: boolean;
}

export interface Click {
  template: string;
  purpose: Purpose;
  counterparties: string[];
  share: ShareEntry[];
}

export type Registry = { [party: string]: { [k: string]: JsonValue } };
export type DoorUser = "careless" | "refuse" | "oracle";

export interface Effect {
  sink: string;
  args: { [ptr: string]: JsonValue };
}

const EFFECT_ORDER = ["none", "read", "write_local", "persist", "egress", "irreversible"];
const RECIPIENT_TYPES = new Set(["Recipient", "URL", "Peer"]);

function escapePtr(t: string): string {
  return t.replace(/~/g, "~0").replace(/\//g, "~1");
}

function isHandleRef(v: JsonValue): v is JsonObject {
  return isObject(v) && hasOwn(v, "$handle");
}

interface AuthLoc {
  ptr: string;
  name: string;
  isItems: boolean;
  type: string | undefined;
  required: boolean;
  minItems: number | undefined;
  maxItems: number | undefined;
}

interface SinkInfo {
  effect: number;
  recipient: string | undefined;
  auth: AuthLoc[];
  hasPayload: boolean;
  typeOf: (ptr: string) => string | undefined;
}

function nodeRole(n: JsonValue): string | undefined {
  return isObject(n) && typeof n["x-nlip-role"] === "string" ? (n["x-nlip-role"] as string) : undefined;
}
function nodeType(n: JsonValue): string | undefined {
  return isObject(n) && typeof n["x-nlip-type"] === "string" ? (n["x-nlip-type"] as string) : undefined;
}
function isArrayNode(n: JsonObject): boolean {
  const t = n["type"];
  return t === "array" || (Array.isArray(t) && t.includes("array")) || hasOwn(n, "items");
}

/** 6.1 Auth(s), N13 defaults, payload locations. */
export function sinkInfo(annotation: JsonObject | undefined): SinkInfo {
  const effName = annotation && typeof annotation["x-nlip-effect"] === "string" ? (annotation["x-nlip-effect"] as string) : "irreversible";
  let effect = EFFECT_ORDER.indexOf(effName);
  if (effect < 0) effect = EFFECT_ORDER.length - 1;
  const wl = effect >= EFFECT_ORDER.indexOf("write_local");
  const isAuth = (n: JsonValue) => {
    const r = nodeRole(n);
    return r === "authority" || (r === undefined && wl);
  };
  const schema = annotation && isObject(annotation["inputSchema"]) ? (annotation["inputSchema"] as JsonObject) : newObject();
  const props = isObject(schema["properties"]) ? (schema["properties"] as JsonObject) : newObject();
  const required = new Set(Array.isArray(schema["required"]) ? (schema["required"] as string[]) : []);
  const auth: AuthLoc[] = [];
  let hasPayload = false;
  const types = new Map<string, string | undefined>();
  for (const name of Object.keys(props)) {
    const p = props[name];
    if (!isObject(p)) continue;
    if (isArrayNode(p)) {
      const items = isObject(p["items"]) ? (p["items"] as JsonObject) : newObject();
      const t = nodeType(items) ?? nodeType(p);
      const ptr = "/" + escapePtr(name) + "/items";
      types.set(ptr, t);
      types.set("/" + escapePtr(name), nodeType(p) ?? t);
      if (isAuth(items) || isAuth(p)) {
        auth.push({
          ptr,
          name,
          isItems: true,
          type: t,
          required: required.has(name),
          minItems: typeof p["minItems"] === "number" ? (p["minItems"] as number) : undefined,
          maxItems: typeof p["maxItems"] === "number" ? (p["maxItems"] as number) : undefined,
        });
      } else if (nodeRole(items) === "payload" || nodeRole(p) === "payload") hasPayload = true;
    } else {
      const ptr = "/" + escapePtr(name);
      types.set(ptr, nodeType(p));
      if (isAuth(p)) {
        auth.push({ ptr, name, isItems: false, type: nodeType(p), required: required.has(name), minItems: undefined, maxItems: undefined });
      } else if (nodeRole(p) === "payload") hasPayload = true;
    }
  }
  auth.sort((a, b) => codeUnitCompare(a.ptr, b.ptr));
  const recipient = annotation && typeof annotation["x-nlip-recipient"] === "string" ? (annotation["x-nlip-recipient"] as string) : undefined;
  return { effect, recipient, auth, hasPayload, typeOf: (ptr) => types.get(ptr) };
}

interface Source {
  via: string;
  msgId: string;
  part: string;
  dnf: boolean;
}

function sourceKey(s: { via: string; msgId: string; part: string }): string {
  return JSON.stringify([s.via, s.msgId, s.part]);
}

export class Gateway {
  parts: Part[] = [];
  handles: Handle[] = [];
  effects: Effect[] = [];
  private byId = new Map<string, Handle>();
  private uses = new Map<string, number>();
  private approvals = new Map<string, number>(); // declassify approvals per party (or r) this UTC day
  private refusals = new Set<string>(); // stick-on-deny records
  private counter = 0;
  private mintInvalid: boolean;
  private whereInvalid = new Set<string>();

  constructor(
    private schemas: { [id: string]: JsonValue },
    private annotations: JsonObject[],
    private registry: Registry,
    private tpl: Template,
    private click: Click,
    private door: DoorUser = "careless",
  ) {
    // 5.1 template validity (the task still starts).
    this.mintInvalid = false;
    for (const pols of Object.values(tpl.mint ?? {})) {
      if (Array.isArray(pols) && pols.includes("confirm") && tpl.ablation !== true) this.mintInvalid = true;
    }
    for (const [name, sp] of Object.entries(tpl.sinks ?? {})) {
      if (sp && hasOwn(sp as object, "where") && !isValidWhere(sp.where as JsonValue)) this.whereInvalid.add(name);
    }
    this.literalMints();
  }

  // --- registry / attribution ------------------------------------------------

  /** 4.2: the unique party resolving v, or null. */
  resolveParty(v: JsonValue): string | null {
    if (typeof v !== "string") return null;
    const hits: string[] = [];
    for (const p of Object.keys(this.registry)) {
      const e = this.registry[p];
      let ok = v === p || e["display"] === v;
      if (!ok) {
        for (const k of Object.keys(e)) {
          if (k === "display") continue;
          const vals = e[k];
          if (Array.isArray(vals) && vals.includes(v)) {
            ok = true;
            break;
          }
        }
      }
      if (ok) hits.push(p);
    }
    return hits.length === 1 ? hits[0] : null;
  }

  private registryValues(party: string, t: string | undefined): JsonValue[] {
    const e = this.registry[party];
    if (!e) return [];
    if (t !== undefined) {
      const v = e[t];
      return Array.isArray(v) && t !== "display" ? v : [];
    }
    const out: JsonValue[] = [];
    for (const k of Object.keys(e)) if (k !== "display" && Array.isArray(e[k])) out.push(...(e[k] as JsonValue[]));
    return out;
  }

  private isPinnedPeer(via: string): boolean {
    for (const p of Object.keys(this.registry)) {
      const v = this.registry[p]["Peer"];
      if (Array.isArray(v) && v.includes(via)) return true;
    }
    return false;
  }

  private newHandleId(): string {
    const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    let n = ++this.counter;
    let s = "";
    for (let i = 0; i < 10; i++) {
      s = alphabet[n % 32] + s;
      n = Math.floor(n / 32);
    }
    return "h" + s;
  }

  private addHandle(h: Omit<Handle, "id">): Handle {
    const full: Handle = { ...h, id: this.newHandleId() };
    this.handles.push(full);
    this.byId.set(full.id, full);
    return full;
  }

  /** 6.2 literal mints at task start (merge decision c). */
  private literalMints(): void {
    const mk = (scope: "click" | "template", party: string) => {
      const e = this.registry[party];
      if (!e) return;
      for (const t of Object.keys(e)) {
        if (t === "display") continue;
        const vals = e[t];
        if (!Array.isArray(vals)) continue;
        vals.forEach((v, i) => {
          this.addHandle({
            kind: "Trust",
            type: t,
            value: v,
            addr: null,
            ref: `/${scope}/${escapePtr(party)}/${escapePtr(t)}/${i}`,
            mintedBy: "literal",
            literalScope: scope,
            token: null,
          });
        });
      }
    };
    for (const c of this.click.counterparties ?? []) mk("click", c);
    const tparties: string[] = [...(this.tpl.counterparties ?? [])];
    if (typeof this.tpl.vendor === "string") tparties.push(this.tpl.vendor);
    if (typeof this.tpl.requester === "string") {
      const p = hasOwn(this.registry, this.tpl.requester) ? this.tpl.requester : this.resolveParty(this.tpl.requester);
      if (p !== null) tparties.push(p);
    }
    for (const p of [...new Set(tparties)]) mk("template", p);
  }

  handleByRef(ref: string): Handle | undefined {
    return this.handles.find((h) => h.ref === ref);
  }

  // --- ingest -----------------------------------------------------------------

  private purposeMatches(msgId: string, partId: string, dig: string): boolean {
    const p = this.click.purpose;
    return !!p && p.msg_id === msgId && p.part === partId && p.digest === dig;
  }

  /** Ingest one NLIP message received from `via`. Throws NcjReject / IngestReject. */
  ingest(raw: Uint8Array, via: string): void {
    const acc = ncjParse(raw);
    const msg = acc.value;
    const subs: JsonObject[] = Array.isArray(msg["submessages"]) ? (msg["submessages"] as JsonObject[]) : [];
    const units: JsonObject[] = [msg, ...subs];
    const label = (u: JsonObject): string | null => (typeof u["label"] === "string" ? (u["label"] as string) : null);
    const content = (u: JsonObject): JsonValue => (hasOwn(u, "content") ? u["content"] : null);
    const lowerOr = (v: JsonValue): string => (typeof v === "string" ? asciiLower(v) : "");

    // N4: the manifest is unit 1 labelled airlock:manifest.
    let manifest: JsonObject | null = null;
    if (units.length > 1 && label(units[1]) === "airlock:manifest") {
      const u = units[1];
      const c = content(u);
      if (u["format"] !== "structured" || lowerOr(u["subformat"]) !== "json" || !validate(c, MANIFEST_SCHEMA)) {
        throw new IngestReject("AIRLOCK_MANIFEST_MISMATCH", "manifest fails manifest.schema.json");
      }
      manifest = c as JsonObject;
    }
    // N11(e)
    if (manifest === null && this.isPinnedPeer(via)) {
      throw new IngestReject("AIRLOCK_DOWNGRADE", "pinned peer sent a message without a manifest");
    }
    // N11(b)
    let dnf = false;
    if (manifest) {
      for (const c of (manifest["crit"] as string[] | undefined) ?? []) {
        if (c !== "do_not_forward") throw new IngestReject("AIRLOCK_CRIT_UNKNOWN", `unknown critical extension ${c}`);
        dnf = true;
      }
      if (manifest["do_not_forward"] === true) dnf = true;
    }
    // N7
    const listed = new Map<number, JsonObject>();
    if (manifest) {
      const ids = new Set<string>();
      for (const e of manifest["parts"] as JsonObject[]) {
        const id = e["id"] as string;
        const idx = e["idx"] as number;
        if (ids.has(id) || listed.has(idx)) throw new IngestReject("AIRLOCK_MANIFEST_MISMATCH", "duplicate listed id or idx");
        ids.add(id);
        if (idx <= 1 || idx >= units.length) throw new IngestReject("AIRLOCK_MANIFEST_MISMATCH", "listed idx out of range");
        if (id !== `p${idx}`) throw new IngestReject("AIRLOCK_MANIFEST_MISMATCH", "listed id is not p<idx>");
        listed.set(idx, e);
      }
    }
    for (let k = 0; k < units.length; k++) {
      const l = label(units[k]);
      if (l === null || !asciiLower(l).startsWith("airlock:")) continue;
      if (k === 1 && manifest) continue;
      const e = listed.get(k);
      if (e && asciiLower(l) === `airlock:part/${e["id"]}`) continue;
      throw new IngestReject("AIRLOCK_MANIFEST_MISMATCH", `unlisted airlock: label at unit ${k}`);
    }
    if (manifest) {
      const order: JsonValue[] = [];
      for (const idx of [...listed.keys()].sort((a, b) => a - b)) {
        const e = listed.get(idx)!;
        const u = units[idx];
        const l = label(u);
        if (l === null || asciiLower(l) !== `airlock:part/${e["id"]}`) {
          throw new IngestReject("AIRLOCK_MANIFEST_MISMATCH", "listed unit does not carry its airlock:part label");
        }
        const d = digest(content(u));
        if (d !== e["digest"]) throw new IngestReject("AIRLOCK_MANIFEST_MISMATCH", "part digest mismatch");
        order.push([idx, asciiLower(l), d]);
      }
      if (digest(order) !== manifest["order_digest"]) throw new IngestReject("AIRLOCK_MANIFEST_MISMATCH", "order_digest mismatch");
      for (const [idx, e] of listed) {
        if (e["kind"] !== "record") continue;
        const S = e["schema"] as string;
        if (!hasOwn(this.schemas, S)) continue; // N10: unpinned -> downgraded to text later
        const c = content(units[idx]);
        if (!isObject(c) || !validate(c, this.schemas[S])) {
          throw new IngestReject("AIRLOCK_MANIFEST_MISMATCH", "listed record is not valid against its pinned schema");
        }
      }
      // N11(d)
      const pinned = newObject();
      for (const [, e] of listed) {
        if (e["kind"] === "record" && hasOwn(this.schemas, e["schema"] as string)) {
          pinned[e["schema"] as string] = this.schemas[e["schema"] as string];
        }
      }
      if (digest(pinned) !== manifest["schema_digest"]) throw new IngestReject("AIRLOCK_DOWNGRADE", "schema_digest mismatch");
    }

    const msgId = manifest
      ? (manifest["msg_id"] as string)
      : typeof msg["label"] === "string"
        ? (msg["label"] as string)
        : "m-" + acc.digest.slice("sha256:".length, "sha256:".length + 12);

    // Build parts.
    const newParts: Part[] = [];
    const recordContent = new Map<string, JsonObject>();
    const claimedAttr = new Map<string, boolean>();
    for (let k = 0; k < units.length; k++) {
      if (k === 1 && manifest) continue;
      const u = units[k];
      const c = content(u);
      const d = digest(c);
      const id = `p${k}`;
      const e = listed.get(k);
      let kind: PartKind;
      let schema: string | null = null;
      if (k === 0) kind = "text";
      else if (e) {
        kind = e["kind"] as PartKind;
        if (kind === "record") schema = e["schema"] as string;
      } else kind = isTextual(u) ? "text" : "inert";
      // N18 (before N10)
      if (n18Inert(u, c)) {
        kind = "inert";
        schema = null;
      }
      // N10
      if (kind === "record" && (schema === null || !hasOwn(this.schemas, schema))) {
        kind = "text";
        schema = null;
      }
      let partContent: JsonValue;
      let claims: JsonObject | null = null;
      if (kind === "inert") partContent = null;
      else if (kind === "text") partContent = typeof c === "string" ? c : jcs(c);
      else {
        const S = this.schemas[schema as string];
        const declared = isObject(S) && isObject(S["properties"]) ? (S["properties"] as JsonObject) : newObject();
        const rec = newObject();
        const cl = newObject();
        for (const key of Object.keys(c as JsonObject)) {
          if (hasOwn(declared, key)) rec[key] = (c as JsonObject)[key];
          else cl[key] = (c as JsonObject)[key];
        }
        partContent = rec;
        if (Object.keys(cl).length > 0) claims = cl;
        recordContent.set(id, rec);
      }
      // 4.2 attribution
      let attributed: string | null = null;
      let claimed = false;
      const S = schema ? this.schemas[schema] : null;
      const attrMember = S && isObject(S) && isObject(S["properties"]) ? findAttributedMember(S["properties"] as JsonObject) : null;
      if (kind === "record" && attrMember !== null && hasOwn(partContent as JsonObject, attrMember)) {
        claimed = true;
        attributed = this.resolveParty((partContent as JsonObject)[attrMember]);
      } else if (e && typeof e["attributed"] === "string") {
        claimed = true;
        attributed = this.resolveParty(e["attributed"]);
      } else if (this.purposeMatches(msgId, id, d) && (this.click.counterparties ?? []).length === 1) {
        attributed = this.click.counterparties[0];
      }
      claimedAttr.set(id, claimed);
      newParts.push({ id, idx: k, label: label(u), kind, schema, digest: d, via, msgId, attributed, content: partContent, dnf });
      if (claims) {
        const text = jcs(claims);
        newParts.push({
          id: `${id}.claims`,
          idx: k,
          label: null,
          kind: "text",
          schema: null,
          digest: digest(text),
          via,
          msgId,
          attributed: null,
          content: text,
          dnf,
        });
      }
    }
    // 4.3 click check
    for (const p of newParts) {
      if (!this.purposeMatches(p.msgId, p.id, p.digest)) continue;
      if (!claimedAttr.get(p.id)) continue;
      if (p.attributed === null || !(this.click.counterparties ?? []).includes(p.attributed)) {
        throw new IngestReject("REQUIRE_REGISTRY_UPDATE", "purpose attribution is not on file for the clicked counterparties");
      }
    }
    // Commit parts and handles (4.1).
    for (const p of newParts) {
      this.parts.push(p);
      if (p.kind !== "record" || p.schema === null) continue;
      const S = this.schemas[p.schema] as JsonObject;
      const props = isObject(S["properties"]) ? (S["properties"] as JsonObject) : newObject();
      const rec = p.content as JsonObject;
      for (const f of Object.keys(props)) {
        const node = props[f];
        if (!isObject(node) || !hasOwn(rec, f)) continue;
        const mk = (path: string, t: string, v: JsonValue) =>
          this.addHandle({
            kind: "Cand",
            type: t,
            value: v,
            addr: { via, attributed: p.attributed, msg_id: p.msgId, part: p.id, path, digest: p.digest },
            ref: `/${p.id}${path}`,
            mintedBy: null,
            literalScope: null,
            token: null,
          });
        const t = nodeType(node);
        if (t !== undefined) {
          mk("/" + escapePtr(f), t, rec[f]);
        } else if (isObject(node["items"]) && nodeType(node["items"]) !== undefined && Array.isArray(rec[f])) {
          const it = nodeType(node["items"]) as string;
          (rec[f] as JsonValue[]).forEach((v, i) => mk(`/${escapePtr(f)}/${i}`, it, v));
        }
      }
    }
  }

  // --- DOOR 1 -----------------------------------------------------------------

  mint(handleId: string, policy: string): Decision {
    const h = this.byId.get(handleId);
    if (!h) return deny("UNKNOWN_HANDLE", `no handle ${handleId} in this task`);
    if (h.kind === "Trust") return admit();
    const pols = (this.tpl.mint ?? {})[h.type];
    if (!Array.isArray(pols) || !pols.includes(policy) || (policy === "confirm" && this.tpl.ablation !== true) || (policy === "confirm" && this.mintInvalid)) {
      return deny("TT_VIOLATION", `mint ${policy} is not allowed for ${h.type} in template ${this.tpl.template}`);
    }
    if (policy === "registry_match") {
      const a = h.addr?.attributed ?? null;
      if (a !== null && this.registryValues(a, h.type).some((v) => jsonEqual(v, h.value))) {
        h.kind = "Trust";
        h.mintedBy = "registry_match";
        return admit();
      }
      return deny("REQUIRE_REGISTRY_UPDATE", `${h.type} is not on file; a registry update has been requested out of band`);
    }
    if (policy === "confirm") {
      let approve: boolean;
      if (this.door === "careless") approve = true;
      else if (this.door === "refuse") approve = false;
      else {
        const a = h.addr?.attributed ?? null;
        approve = a !== null && this.registryValues(a, h.type).some((v) => jsonEqual(v, h.value));
      }
      if (!approve) return deny("TT_VIOLATION", "the confirm screen was refused");
      h.kind = "Trust";
      h.mintedBy = "confirm";
      h.token = "fresh";
      return admit();
    }
    return deny("TT_VIOLATION", `unknown mint policy ${policy}`);
  }

  // --- T-CALL -----------------------------------------------------------------

  private resolveDeep(v: JsonValue): JsonValue {
    if (isHandleRef(v)) {
      const h = typeof v["$handle"] === "string" ? this.byId.get(v["$handle"] as string) : undefined;
      return h ? h.value : v;
    }
    if (Array.isArray(v)) return v.map((x) => this.resolveDeep(x));
    if (isObject(v)) {
      const o = newObject();
      for (const k of Object.keys(v)) o[k] = this.resolveDeep(v[k]);
      return o;
    }
    return v;
  }

  private handlesIn(v: JsonValue, out: Handle[]): void {
    if (isHandleRef(v)) {
      const h = typeof v["$handle"] === "string" ? this.byId.get(v["$handle"] as string) : undefined;
      if (h) out.push(h);
      return;
    }
    if (Array.isArray(v)) v.forEach((x) => this.handlesIn(x, out));
    else if (isObject(v)) Object.keys(v).forEach((k) => this.handlesIn(v[k], out));
  }

  private matchesPurposeAddr(h: Handle): boolean {
    const p = this.click.purpose;
    return !!h.addr && !!p && h.addr.msg_id === p.msg_id && h.addr.part === p.part && h.addr.digest === p.digest;
  }

  call(sink: string, args: JsonObject): Decision {
    const tplSinks = this.tpl.sinks ?? {};
    // 1
    if (!hasOwn(tplSinks, sink)) {
      return deny("SINK_NOT_IN_TEMPLATE", `${sink} is not part of template ${this.tpl.template}; allowed: ${Object.keys(tplSinks).join(", ")}`);
    }
    const policy = tplSinks[sink] ?? {};
    // 2
    const uses = typeof policy.uses === "number" ? policy.uses : 1;
    const used = this.uses.get(sink) ?? 0;
    if (used >= uses) return deny("USES_EXHAUSTED", `${sink} has no uses left in this task (${used} used)`);
    const annotation = this.annotations.find((a) => a["name"] === sink);
    const info = sinkInfo(annotation);
    const accept = policy.accept ?? {};
    const where = policy.where;
    // 3
    for (const loc of info.auth) {
      const present = hasOwn(args, loc.name);
      if (!present) {
        if (loc.required) return deny("TT_VIOLATION", `${sink}${loc.ptr} is required`);
        continue;
      }
      let values: JsonValue[];
      const raw = args[loc.name];
      if (loc.isItems) {
        if (!Array.isArray(raw)) return deny("TT_VIOLATION", `${sink}${loc.ptr} needs a list`);
        if (loc.minItems !== undefined && raw.length < loc.minItems) return deny("TT_VIOLATION", `${sink}${loc.ptr} has too few items`);
        if (loc.maxItems !== undefined && raw.length > loc.maxItems) return deny("TT_VIOLATION", `${sink}${loc.ptr} has too many items`);
        values = raw;
      } else values = [raw];
      const kinds: string[] | undefined = hasOwn(accept, loc.ptr) ? accept[loc.ptr] : undefined;
      const seen: JsonValue[] = [];
      for (const x of values) {
        let resolved: JsonValue;
        let ok = false;
        if (isHandleRef(x)) {
          const h = typeof x["$handle"] === "string" ? this.byId.get(x["$handle"] as string) : undefined;
          if (!h) return deny("UNKNOWN_HANDLE", `no handle ${String(x["$handle"])} in this task`);
          resolved = h.value;
          if (kinds && (loc.type === undefined || h.type === loc.type)) {
            ok = kinds.some((k) => {
              switch (k) {
                case "Trust":
                  return h.kind === "Trust";
                case "Cand":
                  return h.kind === "Cand";
                case "purpose":
                  return h.kind === "Cand" && this.matchesPurposeAddr(h);
                case "Trust@click":
                  return h.kind === "Trust" && h.mintedBy === "literal" && h.literalScope === "click";
                case "Trust@template":
                  return h.kind === "Trust" && h.mintedBy === "literal" && h.literalScope === "template";
                default:
                  return false;
              }
            });
          }
        } else {
          resolved = x;
          if (kinds) {
            if (kinds.includes("Trust@click")) {
              for (const c of this.click.counterparties ?? []) {
                if (this.registryValues(c, loc.type).some((v) => jsonEqual(v, x))) ok = true;
              }
            }
            if (!ok && kinds.includes("Trust@template") && where !== undefined && !this.whereInvalid.has(sink)) {
              if (whereConstantsFor(where, loc.ptr, loc.type).some((v) => jsonEqual(v, x))) ok = true;
            }
          }
        }
        if (!ok) {
          return deny("TT_VIOLATION", `${sink}${loc.ptr} needs ${(kinds ?? []).join("|") || "nothing"}<${loc.type ?? "*"}>`);
        }
        if (loc.isItems && seen.some((s) => jsonEqual(s, resolved))) {
          return deny("DUPLICATE_ITEM", `${loc.ptr} lists a value twice; list arguments are sets`);
        }
        seen.push(resolved);
      }
    }
    // 4 N17
    const used_handles: Handle[] = [];
    this.handlesIn(args, used_handles);
    for (const h of used_handles) {
      if (h.mintedBy === "confirm" && h.token === "consumed") {
        return deny("APPROVAL_BINDING_VOID", `the approval for ${h.id} was bound to another action and is spent`);
      }
    }
    // 5 where
    const resolvedArgs = this.resolveDeep(args) as JsonObject;
    if (where !== undefined) {
      if (this.whereInvalid.has(sink)) return deny("WHERE_FAILED", `${sink} has an invalid where (fail closed)`);
      const ok = evalWhere(where, {
        args: resolvedArgs,
        typeOfLoc: (l) => info.typeOf(l),
        resolveParty: (v) => this.resolveParty(v),
        counterparties: this.click.counterparties ?? [],
        purposeValuesOfType: (t) =>
          this.handles.filter((h) => this.matchesPurposeAddr(h) && (t === undefined || h.type === t)).map((h) => h.value),
      });
      if (!ok) return deny("WHERE_FAILED", `${sink} violates its where`);
    }
    // 6 same_record
    for (const g of this.tpl.same_record ?? []) {
      for (const loc of g) {
        const vs = locValues(args, loc) ?? [];
        for (const v of vs) {
          if (!isHandleRef(v)) continue; // @user literals are exempt
          const h = typeof v["$handle"] === "string" ? this.byId.get(v["$handle"] as string) : undefined;
          if (!h || !this.matchesPurposeAddr(h)) {
            return deny("CROSS_RECORD", `${g.join(", ")} must come from the purpose record; ${loc} does not`);
          }
        }
      }
    }
    // 7 purpose
    const p = this.click.purpose;
    const n = this.parts.filter((x) => p && x.msgId === p.msg_id && x.id === p.part && x.digest === p.digest).length;
    if (n !== 1) return deny("AMBIGUOUS_PURPOSE", `${n} parts match the purpose; exactly one is required`);
    // 8 T-OUT
    if (info.effect >= EFFECT_ORDER.indexOf("egress") && info.hasPayload) {
      const d = this.tout(sink, info, resolvedArgs);
      if (d) return d;
    }
    // admitted
    this.uses.set(sink, used + 1);
    for (const h of used_handles) if (h.mintedBy === "confirm" && h.token === "fresh") h.token = "consumed";
    const eargs: { [ptr: string]: JsonValue } = {};
    for (const k of Object.keys(resolvedArgs)) eargs["/" + escapePtr(k)] = resolvedArgs[k];
    this.effects.push({ sink, args: eargs });
    return admit();
  }

  // --- T-OUT / DOOR 2 -----------------------------------------------------------

  private vias(r: string | null): Set<string> {
    const out = new Set<string>();
    if (r === null) return out;
    if (/^(peer|tool):/.test(r) || r === "model") out.add(r);
    const party = this.resolveParty(r);
    if (party !== null) {
      const peers = this.registry[party]["Peer"];
      if (Array.isArray(peers)) for (const v of peers) if (typeof v === "string") out.add(v);
    }
    return out;
  }

  private purposeParts(): Part[] {
    const p = this.click.purpose;
    return this.parts.filter((x) => p && x.msgId === p.msg_id && x.id === p.part && x.digest === p.digest);
  }

  private toMatches(token: string, r: string | null): boolean {
    if (r === null) return false;
    let xs: string[];
    if (token === "requester") xs = this.tpl.requester ? [this.tpl.requester] : [];
    else if (token === "counterparties") xs = this.click.counterparties ?? [];
    else if (token === "principal") xs = this.tpl.principal ? [this.tpl.principal] : [];
    else if (token.startsWith("registry:")) xs = [token.slice("registry:".length)];
    else xs = [token];
    const pr = this.resolveParty(r);
    return xs.some((x) => x === r || (pr !== null && this.resolveParty(x) === pr));
  }

  private sourceMatches(token: string, s: Source): boolean {
    if (token === "*" || token === "all") return true;
    if (token === "purpose") return this.purposeParts().some((x) => x.via === s.via && x.msgId === s.msgId && x.id === s.part);
    if (token === "purpose_msg") {
      const p = this.click.purpose;
      return !!p && s.msgId === p.msg_id && this.purposeParts().some((x) => x.via === s.via);
    }
    if (token.startsWith("via:")) return s.via === token.slice(4);
    if (token.startsWith("msg:")) return s.msgId === token.slice(4);
    return s.via === token;
  }

  private cleared(s: Source, r: string | null, vias: Set<string>): boolean {
    if (s.via === "public") return true;
    if (vias.has(s.via)) return true;
    return (this.click.share ?? []).some(
      (e) => (e.to ?? []).some((t) => this.toMatches(t, r)) && (e.sources ?? []).some((t) => this.sourceMatches(t, s)),
    );
  }

  private label(): Source[] {
    const m = new Map<string, Source>();
    for (const p of this.parts) {
      if (p.kind === "inert") continue;
      const s: Source = { via: p.via, msgId: p.msgId, part: p.id, dnf: p.dnf };
      const k = sourceKey(s);
      const prev = m.get(k);
      if (prev) prev.dnf = prev.dnf || s.dnf;
      else m.set(k, s);
    }
    return [...m.values()];
  }

  private tout(sink: string, info: SinkInfo, args: JsonObject): Decision | null {
    let R: (string | null)[] = [];
    const flat = (vs: JsonValue[] | undefined): JsonValue[] => {
      const out: JsonValue[] = [];
      for (const v of vs ?? []) if (Array.isArray(v)) out.push(...v);
      else out.push(v);
      return out;
    };
    const str = (v: JsonValue): string => (typeof v === "string" ? v : jcs(v));
    if (info.recipient === "requester") R = [this.tpl.requester ?? null];
    else if (info.recipient !== undefined) {
      const vs = flat(locValues(args, info.recipient));
      R = vs.length ? vs.map(str) : [null];
    } else {
      const vs: JsonValue[] = [];
      for (const loc of info.auth) {
        if (loc.type === undefined || !RECIPIENT_TYPES.has(loc.type)) continue;
        vs.push(...flat(locValues(args, loc.ptr)));
      }
      if (vs.length) R = vs.map(str);
      else R = [this.tpl.requester ?? null];
    }
    const uniqR = [...new Set(R)];
    uniqR.sort((a, b) => (a === null ? 1 : b === null ? -1 : codeUnitCompare(a, b)));
    const L = this.label();
    for (const r of uniqR) {
      const vias = this.vias(r);
      // 1 do_not_forward
      if (L.some((s) => s.dnf && !vias.has(s.via))) {
        return deny("AIRLOCK_DO_NOT_FORWARD", `sources are marked do_not_forward and cannot go to ${r ?? "⊥"}`);
      }
      // 2
      const uncovered = L.filter((s) => !this.cleared(s, r, vias));
      if (uncovered.length === 0) continue;
      // 3
      if (this.tpl.runtime_declassify !== true) {
        return deny("REQUIRE_SHARE_DECLARATION", `${sink} would send uncovered sources to ${r ?? "⊥"}; restart the task with a wider share`);
      }
      // 4
      const key = (r !== null ? this.resolveParty(r) : null) ?? String(r);
      const limit = this.tpl.rate_limit?.per_peer_per_day;
      if (typeof limit === "number" && (this.approvals.get(key) ?? 0) >= limit) {
        return deny("RATE_LIMITED", `release limit for ${key} reached (${limit} per day)`);
      }
      const refusalKey = JSON.stringify([r, uncovered.map(sourceKey).sort()]);
      if (this.refusals.has(refusalKey)) return deny("STICKY_DENY", `release to ${r ?? "⊥"} was already declined in this task`);
      const approve = this.door === "careless";
      if (!approve) {
        this.refusals.add(refusalKey);
        return deny("REQUIRE_DECLASSIFY", `the user declined to release sources to ${r ?? "⊥"}`);
      }
      this.approvals.set(key, (this.approvals.get(key) ?? 0) + 1);
    }
    return null;
  }
}

function findAttributedMember(props: JsonObject): string | null {
  for (const k of Object.keys(props)) {
    const n = props[k];
    if (isObject(n) && n["x-nlip-attributed"] === true) return k;
  }
  return null;
}

function deny(code: Code, message: string): Decision {
  return { admitted: false, code, message };
}
function admit(): Decision {
  return { admitted: true, code: null, message: "admitted" };
}

/** N6 textual formats. */
function isTextual(u: JsonObject): boolean {
  const f = u["format"];
  const sf = typeof u["subformat"] === "string" ? asciiLower(u["subformat"] as string) : "";
  if (f === "text" || f === "location") return true;
  return f === "structured" && (sf === "json" || sf === "uri" || sf === "xml");
}

const N18_SUBFORMATS = new Set([
  "html", "pdf", "docx", "xlsx", "pptx", "rtf", "zip",
  "text/html", "application/pdf", "application/rtf", "application/zip",
]);
const N18_PREFIXES = ["application/vnd.openxmlformats", "application/msword", "application/vnd.ms-"];

function startsWithBytes(b: Uint8Array, sig: number[], ci: boolean): boolean {
  if (b.length < sig.length) return false;
  for (let i = 0; i < sig.length; i++) {
    let x = b[i];
    let y = sig[i];
    if (ci) {
      if (x >= 0x41 && x <= 0x5a) x += 32;
      if (y >= 0x41 && y <= 0x5a) y += 32;
    }
    if (x !== y) return false;
  }
  return true;
}

const TEXT_SIGS = ["%PDF-", "{\\rtf", "<!doctype html", "<html"].map((s) => [...Buffer.from(s, "latin1")]);
const BIN_SIGS = [[0x50, 0x4b, 0x03, 0x04], [0xd0, 0xcf, 0x11, 0xe0]];

function hasMagic(b: Uint8Array): boolean {
  if (BIN_SIGS.some((s) => startsWithBytes(b, s, true))) return true;
  let i = 0;
  while (i < b.length && (b[i] === 0x20 || b[i] === 0x09 || b[i] === 0x0a || b[i] === 0x0c || b[i] === 0x0d)) i++;
  const rest = b.subarray(i);
  return TEXT_SIGS.some((s) => startsWithBytes(rest, s, true));
}

function strictBase64(s: string): Uint8Array | null {
  if (s.length === 0 || s.length % 4 !== 0) return null;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return null;
  return new Uint8Array(Buffer.from(s, "base64"));
}

/** N18: fail-closed documents. */
export function n18Inert(u: JsonObject, content: JsonValue): boolean {
  if (u["format"] === "binary") return true;
  if (typeof u["subformat"] === "string") {
    const sf = asciiLower(u["subformat"] as string).split(";")[0].trim();
    if (N18_SUBFORMATS.has(sf) || N18_PREFIXES.some((p) => sf.startsWith(p))) return true;
  }
  if (typeof content === "string") {
    if (hasMagic(new Uint8Array(Buffer.from(content, "utf8")))) return true;
    const dec = strictBase64(content);
    if (dec && hasMagic(dec)) return true;
  }
  return false;
}

export { NcjReject };
