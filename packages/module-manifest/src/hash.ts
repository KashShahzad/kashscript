// A manifest's name for itself: SHA-256 of its canonical bytes (RFC 8785, the kernel's), the hash every citation uses.
import { canonicalJson } from "@kashscript/attest/chain";

import type { Manifest } from "./format.ts";

const hex = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

export async function manifestHash(m: Manifest): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalJson(m));
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)));
}
