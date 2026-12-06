/**
 * Readers, applied where rows are computed (WS-10; the workspace plan's R13). Beside the manifest since WS-11, 0 of 5,
 * so that a page may apply the same rules with no host code.
 *
 * A view's own readers are asked first, by the host. Then, on every answer:
 *   · a row of an object the seat may not read is dropped, and a field it may not read, at the top and in every nest;
 *   · an act that would fill an input from what the seat may not read is dropped from the row, never turned into a question
 *     (a value the seat may not read must not reach it as a fixed input, nor become something it is asked to type);
 *   · a total over, or grouped by, what the seat may not read is refused, the grouping's label included;
 *   · evidence of a row whose object holds a field the seat may not read is refused: signed bytes cannot be trimmed.
 * Choices are drawn through the same rows (`Choices`), so a choice cannot show what its view would not.
 *
 * Declared views are held at the source too: a lint refuses a view whose rows are computed from a field or a nested kind
 * fewer seats may read than the view (`lints.ts`). A host's hand-written views may read only objects whose fields
 * declare no readers, so a field given readers moves to a declared view first.
 */
import type { Grouping, Manifest, ObjectDecl, Readers, TotalDecl } from "./format.ts";
import type { Row } from "./rows.ts";

/** Who reads: the owner reads everything; anyone else, what their live work mandate's acts open. */
export interface Reader {
  readonly owner: boolean;
  readonly acts: ReadonlySet<string>;
}

const has = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

function objectIn(manifests: readonly Manifest[], kind: string): ObjectDecl | undefined {
  for (const m of manifests) if (has(m.objects, kind)) return m.objects[kind];
  return undefined;
}

/** Whether these readers let this reader read: absent and `every-seat` are everyone's. */
export function mayReadBy(readers: Readers | undefined, r: Reader): boolean {
  return readers === undefined || readers === "every-seat" || r.owner || r.acts.has(readers.holding);
}

/** Whether the reader may read rows of this kind. */
export function mayReadObject(manifests: readonly Manifest[], kind: string, r: Reader): boolean {
  return mayReadBy(objectIn(manifests, kind)?.readers, r);
}

/** Whether the reader may read this field of this kind: the object's readers, then the field's own. */
export function mayReadField(manifests: readonly Manifest[], kind: string, field: string, r: Reader): boolean {
  const o = objectIn(manifests, kind);
  if (o === undefined) return true;
  if (!mayReadBy(o.readers, r)) return false;
  return mayReadBy(has(o.fields, field) ? o.fields[field]!.readers : undefined, r);
}

/** Whether every field of this kind, and the kind itself, is the reader's to read. */
export function mayReadWhole(manifests: readonly Manifest[], kind: string, r: Reader): boolean {
  const o = objectIn(manifests, kind);
  if (o === undefined) return true;
  return mayReadBy(o.readers, r) && Object.values(o.fields).every((fd) => mayReadBy(fd.readers, r));
}

/** Whether an act offered on a row of this kind (nested in a row of `parentKind`) reads, to fill an input, what the reader may not. */
export function actReadsHidden(manifests: readonly Manifest[], act: string, kind: string | null, parentKind: string | null, r: Reader): boolean {
  let d: Manifest["acts"][string] | undefined;
  for (const m of manifests) if (has(m.acts, act)) d = m.acts[act];
  if (d === undefined) return false;
  for (const input of Object.values(d.inputs)) {
    const f = input.fills;
    if (f === undefined || f.field === undefined) continue;
    if (f.from === "row" && kind !== null && !mayReadField(manifests, kind, f.field, r)) return true;
    if (f.from === "parent" && parentKind !== null && !mayReadField(manifests, parentKind, f.field, r)) return true;
    if (f.from === "choice" && f.input !== undefined) {
      const source = d.inputs[f.input]?.kind;
      if (source !== undefined && !mayReadField(manifests, source, f.field, r)) return true;
    }
  }
  // The rule an act is done under is read from a field of type `rule` on its row, or on the row that row is nested in.
  if (d.rule !== null) {
    for (const k of [kind, parentKind]) {
      if (k === null) continue;
      for (const [f, fd] of Object.entries(objectIn(manifests, k)?.fields ?? {})) if (fd.type === "rule" && !mayReadField(manifests, k, f, r)) return true;
    }
  }
  return false;
}

/** The rows a reader is answered: what it may not read dropped, at the top and in every nest, with the acts that would read it. */
export function readableRows(rows: readonly Row[], kind: string, manifests: readonly Manifest[], r: Reader, parentKind: string | null = null): Row[] {
  if (!mayReadObject(manifests, kind, r)) return [];
  const o = objectIn(manifests, kind);
  return rows.map((row) => {
    const fields: Record<string, unknown> = {};
    for (const [f, v] of Object.entries(row.fields)) {
      if (!mayReadField(manifests, kind, f, r)) continue;
      const fd = o !== undefined && has(o.fields, f) ? o.fields[f] : undefined;
      if (fd?.type === "rows" && fd.kind !== undefined && Array.isArray(v)) {
        // A nest of a kind the reader may not read is left out whole: an empty list would say there are none.
        if (!mayReadObject(manifests, fd.kind, r)) continue;
        fields[f] = readableRows(v as Row[], fd.kind, manifests, r, kind);
      } else fields[f] = v;
    }
    return { id: row.id, state: row.state, fields, acts: row.acts.filter((a) => !actReadsHidden(manifests, a, kind, parentKind, r)) };
  });
}

/** A computed view's answer, as this reader may be answered it. */
export function readableAnswer<A extends { readonly rows: readonly Row[]; readonly acts: readonly string[] }>(answer: A, kind: string, manifests: readonly Manifest[], r: Reader): A {
  return { ...answer, rows: readableRows(answer.rows, kind, manifests, r), acts: answer.acts.filter((a) => !actReadsHidden(manifests, a, null, null, r)) };
}

/** The object and field that label each grouping of a total. */
const LABELS: Readonly<Record<string, { readonly kind: string; readonly field: string }>> = {
  procedure: { kind: "procedure", field: "title" },
  place: { kind: "place", field: "name" },
  thing: { kind: "thing", field: "name" },
  project: { kind: "project", field: "title" },
};

/**
 * Whether a total reads what this reader may not: the object counted, the field it is grouped by (for `thing`, a field
 * naming a thing or a kept system; for `period`, every time field), or the grouping's label.
 */
export function totalReadsHidden(decl: TotalDecl, by: Grouping, manifests: readonly Manifest[], r: Reader): boolean {
  if (!mayReadObject(manifests, decl.counts, r)) return true;
  const counted = objectIn(manifests, decl.counts);
  for (const [f, fd] of Object.entries(counted?.fields ?? {})) {
    const groupsBy =
      by === "period" ? fd.type === "time" : f === by || (by === "thing" && fd.type === "ref" && (fd.kind === "thing" || fd.kind === "system"));
    if (groupsBy && !mayReadField(manifests, decl.counts, f, r)) return true;
  }
  const label = LABELS[by];
  return label !== undefined && !mayReadField(manifests, label.kind, label.field, r);
}
