/**
 * @kashscript/attest — the Evidence Commons.
 *
 * Verification is free (Apache-2.0). One package that signs, canonicalizes,
 * witnesses, chains, and **verifies** the three signing families the ecosystem
 * uses — Kash-Event (`DST‖JCS`, via identity-core), DSSE/PAE (Sigstore-compatible),
 * and the Indus dot-token — plus a standalone verifier CLI and compat verifiers
 * for the shipped venture formats. See ADR-0016 (protocol Manifestation, M1).
 */

export * from "./errors";
export * from "./ed25519";
export * from "./dsse";
export * from "./dst";
export * from "./chain";
export * from "./ids";
export * from "./witness";
export * from "./ledger";
export * from "./bundle";
export * from "./countersign";
export * from "./succession";
export * from "./signing";
export * from "./compat";
export * from "./holder";
export * from "./sd-jwt";
export * from "./exchange";
export * from "./profiles";
export * from "./log";

/** Bumped whenever a wire-level verification behaviour changes. KS-Q4: a presentation needs its audience and nonce; the trust list's standing, class and scope are read; status verdicts carry a cache time; the trust log. RW-14: the attestation and mandate tags, and `./attestation`. OS-3h: an OpenTimestamps proof past the limits is not read. OS-11 (2/2): a trust list may name the module manifest's and the seat's DSTs; the `tagged-hash` family; format ids in `FORMAT_REGISTRY`, which `isRegisteredDst` never reads. BK-0: the book's entry tag and format ids (specs/book.md); a head that states no time prints as such. KS-A1: the SD-JWT reader judges a credential's own nbf and exp, and a binding's where its iat is; a declared decision (`decision.declared/1`) is read by `verifyDeclaredDecision`. KS-B2: a countersign report lists every fault, and a withdrawal hides none; a party may be named by `did:key`; a window is two numbers; of one issuer's status lists the newest decides. KS-B3: newest by the reader's own clock, and a newer list that says nothing lifts nothing; a runtime that cannot run a signature's algorithm is said by every reader as that; a window no date holds is none; an audit export is one only under its own payload type. */
export const ATTEST_VERSION = "0.3.0-alpha.15" as const;
