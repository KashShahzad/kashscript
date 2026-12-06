// ============================================================================
// The compiler's id (OS-4; beside the manifest since WS-11, 0 of 5). Frozen:
// written into every draft a seat compiles, so a ledger always replays them
// the same way (`procedure-steps/1`, in attest's FORMAT_REGISTRY since
// OS-11 (2/2), ADR-0041). It lives beside the manifest because a page fills a
// draft's `compiler` input from the declarations alone (`fillOf`), with no
// host code; the compiler itself stays with the host, which reads this
// constant.
// ============================================================================

/** The compiler's id, written into every draft it compiled (frozen once a real entry carries it). */
export const COMPILER = "procedure-steps/1" as const;
