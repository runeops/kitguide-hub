// Test-only JSON Schema 2020-12 evaluator for the keywords gen-schema.mjs emits (no new dependency).
// Throws on any keyword it does not know, so a generator change cannot be silently ignored here.

type Schema = Record<string, unknown>;

const ANNOTATIONS = new Set(["$schema", "$id", "$comment", "title", "description", "examples", "format", "$defs"]);
const KNOWN = new Set([
  ...ANNOTATIONS,
  "$ref", "type", "const", "enum", "pattern", "maxLength", "minimum", "maximum",
  "minItems", "maxItems", "items", "required", "properties", "additionalProperties",
  "oneOf", "allOf", "if", "then", "else", "not",
]);

function typeOf(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  if (typeof v === "number") return Number.isInteger(v) ? "integer" : "number";
  return typeof v;
}

function typeMatches(want: string, v: unknown): boolean {
  const t = typeOf(v);
  return t === want || (want === "number" && t === "integer");
}

function deepEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** Every keyword used anywhere in the schema. */
export function keywords(schema: unknown, out = new Set<string>()): Set<string> {
  if (Array.isArray(schema)) for (const s of schema) keywords(s, out);
  else if (typeof schema === "object" && schema !== null) {
    for (const [k, v] of Object.entries(schema)) {
      out.add(k);
      if (k === "properties" || k === "$defs") for (const s of Object.values(v as object)) keywords(s, out);
      else if (k !== "examples" && k !== "const" && k !== "enum" && k !== "required") keywords(v, out);
    }
  }
  return out;
}

export function makeValidator(root: Schema): (v: unknown) => boolean {
  const resolve = (ref: string): Schema => {
    const m = /^#\/\$defs\/(.+)$/.exec(ref);
    const defs = root.$defs as Record<string, Schema> | undefined;
    const s = m && defs ? defs[m[1] as string] : undefined;
    if (!s) throw new Error(`unresolved $ref ${ref}`);
    return s;
  };

  const valid = (s: Schema, v: unknown): boolean => {
    for (const k of Object.keys(s)) if (!KNOWN.has(k)) throw new Error(`mini-schema: unsupported keyword ${k}`);
    if (typeof s.$ref === "string" && !valid(resolve(s.$ref), v)) return false;
    if (s.type !== undefined) {
      const types = Array.isArray(s.type) ? (s.type as string[]) : [s.type as string];
      if (!types.some((t) => typeMatches(t, v))) return false;
    }
    if ("const" in s && !deepEqual(s.const, v)) return false;
    if (Array.isArray(s.enum) && !s.enum.some((e) => deepEqual(e, v))) return false;
    if (typeof v === "string") {
      if (typeof s.maxLength === "number" && [...v].length > s.maxLength) return false;
      if (typeof s.pattern === "string" && !new RegExp(s.pattern, "u").test(v)) return false;
    }
    if (typeof v === "number") {
      if (typeof s.minimum === "number" && v < s.minimum) return false;
      if (typeof s.maximum === "number" && v > s.maximum) return false;
    }
    if (Array.isArray(v)) {
      if (typeof s.minItems === "number" && v.length < s.minItems) return false;
      if (typeof s.maxItems === "number" && v.length > s.maxItems) return false;
      if (s.items !== undefined && !v.every((item) => valid(s.items as Schema, item))) return false;
    }
    if (typeOf(v) === "object") {
      const o = v as Record<string, unknown>;
      const props = (s.properties ?? {}) as Record<string, Schema>;
      if (Array.isArray(s.required) && !s.required.every((k: string) => Object.hasOwn(o, k))) return false;
      for (const [k, val] of Object.entries(o)) {
        if (Object.hasOwn(props, k)) {
          if (!valid(props[k] as Schema, val)) return false;
        } else if (s.additionalProperties === false) return false;
      }
    }
    if (Array.isArray(s.oneOf) && s.oneOf.filter((sub) => valid(sub as Schema, v)).length !== 1) return false;
    if (Array.isArray(s.allOf) && !s.allOf.every((sub) => valid(sub as Schema, v))) return false;
    if (s.not !== undefined && valid(s.not as Schema, v)) return false;
    if (s.if !== undefined) {
      const branch = valid(s.if as Schema, v) ? s.then : s.else;
      if (branch !== undefined && !valid(branch as Schema, v)) return false;
    }
    return true;
  };

  return (v) => valid(root, v);
}
