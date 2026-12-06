// H-02: field catalog. Loads formats/guildhub/v1/catalog.json (the allowlist; source of truth for
// guildhub-share) and compiles it once into a lookup tree the validator walks. The same file generates
// envelope.schema.json (scripts/gen-schema.mjs, which also lints it). Compilation throws on a shape it does
// not understand, so a bad catalog fails closed at load instead of accepting more than it lists.
import catalogJson from "../../formats/guildhub/v1/catalog.json" with { type: "json" };

export interface CatalogField {
  path: string;
  type: "string" | "integer" | "boolean" | "array";
  nullable?: true;
  const?: string | number;
  enum?: string[];
  ids?: string[];
  pattern?: string;
  format?: "date-time";
  max_length?: number;
  minimum?: number;
  maximum?: number;
  min_items?: number;
  max_items?: number;
  items?: "object" | "section";
  unique_by?: string;
  present_iff_null?: string;
  label: string;
  example: unknown;
  group: string;
  audience: string;
  retention: string;
}

export interface CatalogSection {
  kind: string;
  section_version: number;
  consent_group: string;
  label: string;
  audience: string;
  retention: string;
  fields: CatalogField[];
}

export interface Catalog {
  catalog: string;
  catalog_version: number;
  description: string;
  family_prefix: string;
  format: string;
  schema_version: number;
  max_bytes: number;
  vocab: { audience: Record<string, string>; retention: Record<string, string> };
  envelope: CatalogField[];
  sections: CatalogSection[];
}

export const CATALOG = catalogJson as unknown as Catalog;

// ---- compiled tree ----

export interface LeafNode {
  node: "leaf";
  type: "string" | "integer" | "boolean";
  nullable: boolean;
  constValue?: string | number;
  enumValues?: ReadonlySet<string>;
  ids?: ReadonlySet<string>;
  pattern?: RegExp;
  dateTime: boolean;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
}

export interface ObjectNode {
  node: "object";
  props: Map<string, Node>;
  required: string[];
  /** [field, sibling]: field is present if and only if sibling is null. */
  iffNull: Array<readonly [string, string]>;
}

export interface ArrayNode {
  node: "array";
  min: number;
  max: number;
  /** "section" items are dispatched by kind through SECTIONS. */
  item: ObjectNode | "section";
  uniqueBy?: string;
}

export type Node = LeafNode | ObjectNode | ArrayNode;

export interface SectionDef {
  version: number;
  node: ObjectNode;
}

function fail(why: string): never {
  throw new Error(`guildhub catalog: ${why}`);
}

function newObject(): ObjectNode {
  return { node: "object", props: new Map(), required: [], iffNull: [] };
}

function leaf(f: CatalogField): LeafNode {
  if (f.type === "array") fail(`${f.path}: not a leaf`);
  const n: LeafNode = { node: "leaf", type: f.type, nullable: f.nullable === true, dateTime: f.format === "date-time" };
  if (f.const !== undefined) n.constValue = f.const;
  if (f.enum) n.enumValues = new Set(f.enum);
  if (f.ids) n.ids = new Set(f.ids);
  if (f.pattern !== undefined) n.pattern = new RegExp(f.pattern, "u");
  if (f.max_length !== undefined) n.maxLength = f.max_length;
  if (f.minimum !== undefined) n.minimum = f.minimum;
  if (f.maximum !== undefined) n.maximum = f.maximum;
  if (n.type === "string" && n.constValue === undefined && !n.enumValues && (!n.pattern || n.maxLength === undefined)) {
    fail(`${f.path}: open string without pattern and max_length`);
  }
  return n;
}

/** Inserts each field under `root`, following "name[]" segments into array items. Parents come first. */
function build(fields: CatalogField[], prefix: string, root: ObjectNode): ObjectNode {
  for (const f of fields) {
    if (!f.path.startsWith(prefix)) fail(`${f.path}: outside ${prefix || "envelope"}`);
    const segs = f.path.slice(prefix.length).split(".");
    const name = segs.pop() ?? fail(`${f.path}: empty path`);
    let obj = root;
    for (const seg of segs) {
      const parent = seg.endsWith("[]") ? obj.props.get(seg.slice(0, -2)) : undefined;
      if (parent?.node !== "array" || parent.item === "section") fail(`${f.path}: parent is not an array of objects`);
      obj = parent.item;
    }
    if (obj.props.has(name) || name === "__proto__") fail(`${f.path}: duplicate or reserved name`);
    let n: Node;
    if (f.type === "array") {
      const item = f.items === "section" ? "section" : f.items === "object" ? newObject() : fail(`${f.path}: bad items`);
      n = { node: "array", min: f.min_items ?? fail(`${f.path}: min_items`), max: f.max_items ?? fail(`${f.path}: max_items`), item };
      if (f.unique_by !== undefined) n.uniqueBy = f.unique_by;
    } else {
      n = leaf(f);
    }
    obj.props.set(name, n);
    if (f.present_iff_null === undefined) obj.required.push(name);
    else obj.iffNull.push([name, f.present_iff_null]);
  }
  return root;
}

export const ENVELOPE: ObjectNode = build(CATALOG.envelope, "", newObject());

/**
 * Compile one section's catalog fields into its lookup tree (parents before children). H-06b's guild addon matrix
 * (src/routes/read.ts) compiles the subset of a section's fields a viewer's role may see.
 */
export function compileSection(fields: CatalogField[]): ObjectNode {
  return build(fields, "sections[].", newObject());
}

export const SECTIONS: ReadonlyMap<string, SectionDef> = new Map(
  CATALOG.sections.map((s) => [s.kind, { version: s.section_version, node: compileSection(s.fields) }]),
);

if (!CATALOG.format.startsWith(CATALOG.family_prefix) || CATALOG.family_prefix !== "guildhub-") fail("format/family_prefix");
if (ENVELOPE.props.get("sections")?.node !== "array") fail("envelope has no sections array");
