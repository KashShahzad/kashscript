/**
 * The names a JSON text gives twice inside one object (KS-A1b; ADR-0050's note of 2026-12-24).
 *
 * `JSON.parse` keeps the last of two members with one name, and says nothing. Another parser may keep the first,
 * or refuse, so the same signed bytes can be read as two different records. A parsed value cannot show that it
 * happened: only the text can.
 *
 * A linear scan with a stack of its own, so a deeply nested text cannot exhaust the caller's. Parse the text first:
 * on one `JSON.parse` does not accept, this may throw, and its answer means nothing.
 */

export type JsonPath = readonly (string | number)[];

/** One open object (`names`) or array (`names` null), with the member or index being read in it. */
interface Open {
  readonly names: Set<string> | null;
  at: string | number;
  /** In an object: the next string is a member's name, not a value. */
  naming: boolean;
}

/**
 * The path of every member whose name its object has already given, in the text's order. Names are compared as a
 * parser reads them, so `"exp"` and `"\u0065xp"` are one name. Lazy: a caller that needs only to know whether
 * there is one takes the first. A caller that reads them all gives `deepest`, the longest path it wants: a repeat
 * below it is passed over with no path built, since a text anyone can write may hold a great many, each very deep.
 */
export function* repeatedNames(text: string, deepest = Infinity): Generator<JsonPath, void, void> {
  const open: Open[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    const top = open[open.length - 1];
    if (c === '"') {
      const from = i++;
      while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
      if (top === undefined || top.names === null || !top.naming) continue;
      const name = JSON.parse(text.slice(from, i + 1)) as string;
      top.at = name;
      top.naming = false;
      if (!top.names.has(name)) top.names.add(name);
      else if (open.length <= deepest) yield open.map((o) => o.at);
    } else if (c === "{") open.push({ names: new Set(), at: "", naming: true });
    else if (c === "[") open.push({ names: null, at: 0, naming: false });
    else if (c === "}" || c === "]") open.pop();
    else if (c === "," && top !== undefined) {
      if (top.names === null) top.at = (top.at as number) + 1;
      else top.naming = true;
    }
  }
}

/** Whether any object in a JSON text, at any depth, names a member twice. */
export const namesTwice = (text: string): boolean => repeatedNames(text).next().done !== true;
