/**
 * Two readings (KS-W2's fresh read). A checker takes any error for a fault in what it reads, and the error may be the
 * runtime's own: on a phone out of memory for a moment, a good request was "not signed by who it says it's from". So
 * the wallet takes no refusal, and no *no*, from one reading alone. Only for what signs nothing, writes nothing and asks
 * the person nothing.
 */

import { WalletError } from "./errors";

const wordOf = (e: unknown): string | null => (e instanceof WalletError ? e.code : null);

/** What the largest record takes: more than any step of a reading asks for. */
const ROOM = 262_144;

/**
 * Read once more, but only where the runtime has room, asked for here: where it has none its own error is thrown. So one
 * shortage, however long it lasts, never answers two readings.
 */
export function again<T>(read: () => T): T {
  void new Uint8Array(ROOM);
  return read();
}

/** What may refuse: a refusal stands where a second reading has the same word for it; where it has not, a third decides. */
export async function sure<T>(read: () => Promise<T>): Promise<T> {
  let word: string | null;
  try {
    return await read();
  } catch (e) {
    word = wordOf(e);
  }
  try {
    await again(read);
  } catch (e) {
    if (wordOf(e) === word) throw e;
  }
  return again(read);
}

/** What answers and does not refuse: what two readings of it agree on or, where they differ, a third. */
export async function agreed<T>(read: () => Promise<T>): Promise<T> {
  const first = JSON.stringify(await read());
  const second = await again(read);
  return JSON.stringify(second) === first ? second : again(read);
}
