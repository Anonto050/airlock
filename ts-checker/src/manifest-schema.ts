// Copy of spec/skills/airlock-spec/schemas/airlock/1.0/manifest.schema.json (normative, spec-0.9).
import { JsonValue } from "./json.js";

export const MANIFEST_SCHEMA: JsonValue = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  $id: "https://airlock.invalid/spec/schemas/airlock/1.0/manifest.schema.json",
  type: "object",
  additionalProperties: false,
  required: ["airlock", "msg_id", "schema_digest", "parts", "order_digest"],
  properties: {
    airlock: { const: "1.0" },
    msg_id: { type: "string", minLength: 1, maxLength: 128 },
    schema_digest: { $ref: "#/$defs/digest" },
    order_digest: { $ref: "#/$defs/digest" },
    crit: { type: "array", items: { type: "string", minLength: 1 }, uniqueItems: true },
    do_not_forward: { type: "boolean" },
    parts: {
      type: "array",
      maxItems: 255,
      items: {
        type: "object",
        additionalProperties: false,
        required: ["id", "idx", "kind", "digest"],
        properties: {
          id: { type: "string", pattern: "^p[1-9][0-9]*$" },
          idx: { type: "integer", minimum: 2, maximum: 256 },
          kind: { enum: ["text", "record", "inert"] },
          schema: { type: "string", pattern: "^[a-z0-9_.-]+/[a-z0-9_.-]+@[0-9]+(\\.[0-9]+)?$" },
          digest: { $ref: "#/$defs/digest" },
          attributed: { type: "string", minLength: 1 },
        },
        if: { properties: { kind: { const: "record" } } },
        then: { required: ["schema"] },
      },
    },
  },
  $defs: {
    digest: { type: "string", pattern: "^sha256:[0-9a-f]{64}$" },
  },
};
