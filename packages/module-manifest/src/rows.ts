// ============================================================================
// The row and the rule citation, as they cross the wire (WS-11, 0 of 5), so
// that a page that holds only this package can read what a view answers
// (F13).
// ============================================================================

/** A row of a view, as it is computed and as a page holds it. */
export interface Row {
  readonly id: string;
  readonly state: string;
  readonly fields: Readonly<Record<string, unknown>>;
  /** The acts this seat may do on this row now. */
  readonly acts: readonly string[];
}

/** How an entry names the rule it was done under: the procedure's version, and the entry that published it. */
export interface RuleCitation {
  /** `<procedure id>@<version>`. */
  readonly id: string;
  /** The content id of the entry that published the rule: SHA-256 hex of its DSSE payload. */
  readonly hash: string;
}
