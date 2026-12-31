/**
 * @kashscript/attest/holder — the verification half of the holder contract
 * (specs/holder-contract.md): the export bundle and holding manifest, the trust
 * list, and the status list. Everything here is offline except
 * `fetchStatusLists`, which takes `fetch` explicitly.
 */

export * from "./keys";
export * from "./trust-list";
export * from "./status-list";
export * from "./export";
export * from "./gzip";
/** How deep a stranger's JSON may nest, and the check of it, so a reader that walks a record for itself takes this bound and never writes its own (KS-B2). */
export { DEEPEST_JSON, nestsTooDeep } from "../json-depth";
/** How far ahead of its reader's clock a list may be dated and still be the newest, so a wallet that keeps lists goes by the same number (KS-B3). */
export { CLOCK_SKEW_SEC } from "../unix-time";
