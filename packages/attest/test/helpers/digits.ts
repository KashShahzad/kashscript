/**
 * How many base58 digits a call turns into a number on its way (KS-B3): identity-core makes a `BigInt` of each, so the
 * calls of it are counted, whatever the call ends in. Writing base58 makes one of each byte too, so where a call does
 * both, a test compares it with itself, its text one digit longer.
 */
export async function digitsDecoded(call: () => unknown): Promise<number> {
  const real = globalThis.BigInt;
  let digits = 0;
  globalThis.BigInt = new Proxy(real, {
    apply(make, self, args: [bigint]) {
      digits++;
      return Reflect.apply(make, self, args) as bigint;
    },
  });
  try {
    await call();
  } catch {
    // What it ends in is another test's.
  } finally {
    globalThis.BigInt = real;
  }
  return digits;
}
