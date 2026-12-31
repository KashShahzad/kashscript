/**
 * KS-B3's seam for a runtime whose WebCrypto does not know an algorithm, as an older browser's does not know Ed25519.
 * Each key of that algorithm is refused with the error WebCrypto gives, and every other call is run as it is.
 */

/** An algorithm a runtime may lack, by the word WebCrypto is given for it. */
export type Lacking = "Ed25519" | "P-256";

/** Run a call where WebCrypto reads no key of this algorithm, and put the real reader back. */
export async function lacking<T>(alg: Lacking, call: () => T | Promise<T>): Promise<T> {
  const { subtle } = crypto;
  const real = subtle.importKey;
  subtle.importKey = ((format: KeyFormat, key: unknown, named: unknown, ...rest: unknown[]) =>
    JSON.stringify(named).includes(alg)
      ? Promise.reject(new DOMException("Unrecognized algorithm name", "NotSupportedError"))
      : (real as (...args: unknown[]) => Promise<CryptoKey>).call(subtle, format, key, named, ...rest)) as typeof subtle.importKey;
  try {
    return await call();
  } finally {
    subtle.importKey = real;
  }
}

/** The same, for a test that compares answers: what the call answered, or the code of the error it threw, or that error as text where it has none. */
export async function saidLacking(alg: Lacking, call: () => unknown): Promise<unknown> {
  try {
    return await lacking(alg, call);
  } catch (e) {
    return (e as { readonly code?: unknown } | null)?.code ?? String(e);
  }
}
