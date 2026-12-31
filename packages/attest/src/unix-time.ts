/**
 * A unix time from a stranger's bytes, as a date (KS-A1d; ADR-0050's note of 2026-12-24).
 *
 * JSON holds numbers no date does: a `Date` ends some 270,000 years either way of 1970, and asked to write a time past
 * that it throws. So a reader asks whether a number can be a date before it takes it as a time, and a text that must
 * say whatever time it was given says the number itself where there is no date.
 */

/**
 * How far two honest clocks may differ, in seconds: the kernel's one allowance. An issuer's claimed time may run this far
 * ahead of a witness's (the log's time verdict), and a status list this far ahead of its reader's clock (KS-B3). It
 * stands here because this file imports nothing.
 */
export const CLOCK_SKEW_SEC = 300;

/** Whether a value is a number of seconds since 1970 that this runtime can say as a date. */
export function isDateable(unix: unknown): unix is number {
  return typeof unix === "number" && !Number.isNaN(new Date(unix * 1000).getTime());
}

/** A number of seconds since 1970 as text: the date, or the number itself where no date holds it. Throws for no number. */
export function unixText(unix: number): string {
  return isDateable(unix) ? new Date(unix * 1000).toISOString().replace(".000Z", "Z") : `unix time ${unix}`;
}
