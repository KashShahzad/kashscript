// ============================================================================
// The objects an act's data names (OS-4; beside the manifest since WS-11,
// 0 of 5). A device names, in every entry, the objects the act touches:
// every id its data carries, with its kind, sorted. A host computes this
// from the manifests in force for it; a page needs the same with no host
// code, from the manifests it checked itself, so each function here takes
// those manifests first.
// ============================================================================

import type { ActDecl, Manifest } from "./format.ts";

/** The id prefix the manifests give an object kind (`work` for `work_<24 hex>`), or null. */
export function prefixOf(manifests: readonly Manifest[], kind: string): string | null {
  for (const m of manifests) {
    const o = Object.prototype.hasOwnProperty.call(m.objects, kind) ? m.objects[kind] : undefined;
    if (o?.id !== undefined) return o.id;
  }
  return null;
}

const idPattern = (prefix: string): RegExp => new RegExp(`^${prefix}_[0-9a-f]{24}$`);

/** The kind of object an id names, by its prefix, among the kinds allowed. */
export function kindOfId(manifests: readonly Manifest[], id: string, kinds: readonly string[]): string | null {
  for (const k of kinds) {
    const p = prefixOf(manifests, k);
    if (p !== null && idPattern(p).test(id)) return k;
  }
  return null;
}

/** The objects an act touches, as its entry names them: every id its data carries, with its kind, sorted. */
export function objectsOf(manifests: readonly Manifest[], decl: ActDecl, values: Readonly<Record<string, unknown>>): { readonly kind: string; readonly id: string }[] {
  const out: { kind: string; id: string }[] = [];
  for (const [name, d] of Object.entries(decl.inputs)) {
    const v = values[name];
    if (typeof v !== "string") continue;
    if (d.type === "new-id" || d.type === "id") out.push({ kind: d.kind!, id: v });
    else if (d.type === "ref") {
      const kind = d.kinds !== undefined ? kindOfId(manifests, v, d.kinds) : d.kind!;
      if (kind !== null) out.push({ kind, id: v });
    }
  }
  return out.sort((a, b) => (a.kind === b.kind ? (a.id < b.id ? -1 : a.id > b.id ? 1 : 0) : a.kind < b.kind ? -1 : 1));
}
