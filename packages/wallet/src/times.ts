/**
 * A credential's own times, read as attest reads them (KS-W1; KS-A1, ADR-0050 §3), in one place for every path that
 * offers, shows or counts a copy: so the wallet never offers one the reader at a door will call expired, nor hides one
 * it would take.
 *
 * `exp` and `nbf` are NumericDates (RFC 7519 §2): a finite number of seconds, a fraction allowed. A credential is over in
 * the very second `exp` names, and good from the one `nbf` names, with no leeway. Either there and no such number is no
 * time at all, and nothing with it is good at any time.
 */

export type TimeState = "good" | "over" | "not-yet" | "unreadable";

/** Absent (null), a NumericDate, or `"invalid"`. Absent is a name that is not there: a `null` is there, and is no number. */
function timeClaim(claims: Readonly<Record<string, unknown>>, name: "exp" | "nbf"): number | null | "invalid" {
  if (!Object.prototype.hasOwnProperty.call(claims, name)) return null;
  const v = claims[name];
  return typeof v === "number" && Number.isFinite(v) ? v : "invalid";
}

export function timeState(claims: Readonly<Record<string, unknown>>, nowSec: number): TimeState {
  const exp = timeClaim(claims, "exp");
  const nbf = timeClaim(claims, "nbf");
  if (exp === "invalid" || nbf === "invalid") return "unreadable";
  if (exp !== null && nowSec >= exp) return "over";
  if (nbf !== null && nowSec < nbf) return "not-yet";
  return "good";
}

/**
 * When the wallet lets a credential go: the whole second at or before its `exp`, as attest's own ceiling on a kept record
 * is, since a manifest's dates are whole seconds. Null where it has none that can be read.
 */
export function endOf(claims: Readonly<Record<string, unknown>>): number | null {
  const exp = timeClaim(claims, "exp");
  return typeof exp === "number" ? Math.floor(exp) : null;
}
