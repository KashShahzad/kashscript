/**
 * @kashscript/identity-core — main export surface.
 *
 * Pure deterministic cryptography + DID Document formatting for the
 * `did:kash` method. Zero runtime dependencies (WebCrypto API only).
 * No network code. No storage code. Bytes in, strings/objects out.
 */

export * from "./errors";
export * from "./base58";
export * from "./base64url";
export * from "./hex";
export * from "./utf8";
export * from "./canonical";
export * from "./keys";
export * from "./p256";
export * from "./runtime";
export * from "./did";
export * from "./did-key";
export * from "./did-web";
export * from "./document";
export * from "./signatures";
export * from "./signer";
export * from "./ed25519-strict";

/** The package's own version, held to its `package.json` by a test. */
export const IDENTITY_CORE_VERSION = "0.5.0-alpha.1" as const;
