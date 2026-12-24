/**
 * How deep a stranger's JSON may nest (KS-A1c; ADR-0050's note of 2026-12-24).
 *
 * A reader that walks a value goes as deep as the value does, so without a bound of its own the sender decides what
 * reading costs, and whether the reader's stack holds. JSON sets no limit, and RFC 8259 §9 lets a reader set one: "An
 * implementation may set limits on the maximum depth of nesting."
 */

/**
 * The most levels attest's readers take. A level is one object or list open inside another, and the outermost is the
 * first: `{}` is one level, `{"a":[]}` is two. No record or token made here comes near it.
 */
export const DEEPEST_JSON = 64;

/** What a refusal says of a value past the bound, after what the value is: "the claim nests more than 64 levels deep". */
export const NESTS_TOO_DEEP = `nests more than ${DEEPEST_JSON} levels deep`;

/**
 * Whether a parsed JSON value nests past {@link DEEPEST_JSON}. It goes level by level and never calls itself, so no
 * value can exhaust the stack here, and it looks no further than one level past the bound.
 */
export function nestsTooDeep(value: unknown): boolean {
  // Each object and list once, by level: a value JSON.parse made shares none, and one a program built may.
  let level: ReadonlySet<object> = new Set(typeof value === "object" && value !== null ? [value] : []);
  for (let depth = 1; level.size > 0; depth++) {
    if (depth > DEEPEST_JSON) return true;
    const next = new Set<object>();
    for (const open of level) for (const v of Object.values(open) as unknown[]) if (typeof v === "object" && v !== null) next.add(v);
    level = next;
  }
  return false;
}
