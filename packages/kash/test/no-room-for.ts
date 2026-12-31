/**
 * A preload: a child process in which there is no room for one text, the JSON that holds what `NO_ROOM_FOR` says (KS-B3).
 * `bun --preload ./test/no-room-for.ts src/bin/kash.ts …`.
 */

const real = JSON.parse;
const held = process.env.NO_ROOM_FOR ?? "";
JSON.parse = ((text: string, ...rest: never[]) => {
  if (held !== "" && typeof text === "string" && text.includes(held)) throw new RangeError("Out of memory");
  return real(text, ...rest) as unknown;
}) as typeof JSON.parse;

export {};
