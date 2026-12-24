/**
 * Whether a credential of the copy's type can be read as a copy (KS-A1d; ADR-0050's note of 2026-12-24; not exported).
 *
 * `copyClaimsOf` and `copyClaimsOfCountersigned` write every member as the kind `AttestationView` gives it. A stranger's
 * issuer may sign anything under the same type, and a page or a command that took a member as the view's type says would
 * show what is no class, or stop on what cannot be written as text.
 */

import { isDateable } from "../unix-time";

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
const isText = (v: unknown): v is string => typeof v === "string";

/** What each member is where it is there: `AttestationView`'s own kinds. */
const HEAD: Readonly<Record<string, (v: unknown) => boolean>> = {
  profile: isText,
  grade: (v) => typeof v === "number",
  practice: (v) => typeof v === "boolean",
};
const CLAIMS: Readonly<Record<string, (v: unknown) => boolean>> = {
  reference: isPlainObject,
  statement: isText,
  claimedAt: isText,
  mandate: isPlainObject,
  supersedes: isText,
  contests: isText,
  reasons: (v) => Array.isArray(v) && v.every(isText),
  record: isText,
  credentialStatus: isPlainObject,
};
const oddOne = (kinds: typeof CLAIMS, of: Readonly<Record<string, unknown>>): string | undefined => Object.keys(kinds).find((name) => of[name] !== undefined && !kinds[name]!(of[name]));

/** Why these claims are no attestation copy's, in words for a person; null for a copy's. */
export function whyNoCopy(claims: Readonly<Record<string, unknown>>): string | null {
  const head = claims.attestation;
  if (!isPlainObject(head) || !isText(head.kind) || !isText(head.outcome)) return "it does not say what it attests";
  // Every view says when its copy ends.
  if (!isDateable(claims.exp)) return "it says no end, or one no date can hold";
  const odd = oddOne(HEAD, head) ?? oddOne(CLAIMS, claims);
  return odd === undefined ? null : `its ${odd} is not what a copy's is`;
}
