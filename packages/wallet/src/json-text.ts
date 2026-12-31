/**
 * A stranger's JSON, read so that what an app shows is what the bytes say (KS-W2).
 *
 * A person signs bytes and is shown what `JSON.parse` made of them, and the two can differ without a word: of two members
 * with one name it keeps the last, and a number it cannot hold it rounds. Text can also be written so that a screen
 * shows something else than it says. So a record is read for signing only where neither is so. Everything here walks its
 * text once, with no recursion, and answers in words for a developer.
 */

import { DEEPEST_JSON } from "@kashscript/attest/holder";
import { rethrowIfOutOfRoom } from "./runtimes-own";

/** The deepest a record nests that is read here: as deep as attest itself walks one, by attest's own number (KS-B2). */
export { DEEPEST_JSON };

/** The longest a number is written. JavaScript writes none in more than 25 characters, and one that needs more is not one it holds. */
const LONGEST_NUMBER = 40;

/** The marks that order what stands beside them from right to left, as such a letter does, and that no screen shows. */
const TURNS = /[\u061c\u200f\u202b\u2067]/;
/**
 * The letters written from right to left, with Arabic's own digits, which are too; and the letters written from left to
 * right. What is in neither says nothing of the order: a digit, Urdu's among them, a sign, a space, a picture, a point on
 * a letter. By UTF-16 unit, a plane's letters by the first half of their pairs.
 */
const FROM_THE_RIGHT = /[\u05d0-\u05ea\u0620-\u064a\u0660-\u0669\u0671-\u06d3\u06ee\u06ef\u06fa-\u06ff\u0710-\u072f\u074d-\u07a5\u07c0-\u07ea\u0800-\u0815\u0840-\u0858\u0860-\u088e\u08a0-\u08c9\ufb1d\ufb1f-\ufdff\ufe70-\ufefc\ud802\ud803\ud83a\ud83b]/;
const FROM_THE_LEFT = /[A-Za-z\u00c0-\u02b8\u0370-\u058f\u0900-\u1fff\u2c00-\u2dff\u3005-\ud801\ud804-\ud839\ud840-\udb3f\uf900-\ufb17\uff21-\uffdc]/;

/** A variation selector: it chooses a form of the character before it, and is not seen itself. */
const isSelector = (c: number): boolean => (c >= 0xfe00 && c <= 0xfe0f) || (c >= 0xe0100 && c <= 0xe01ef);

/**
 * Whether a text holds what hides words, or turns them round, so that a screen shows otherwise than it says:
 *
 * - the two overrides (U+202D, U+202E), which show letters in another order than they are written;
 * - an unseen mark that orders from right to left, where the nearest letter on neither side of it is written so, on its
 *   own line, since a screen orders each by itself: with one before `500 / 100` it shows `100 / 500`, and nothing says why;
 * - a control character, but a tab and a line's end: no screen shows it, and a terminal does what it says;
 * - the tag characters and the rest of their block (U+E0000 to U+E0FFF) and the interlinear marks (U+FFF9 to U+FFFB),
 *   which carry words no screen shows; variation selectors carry them too, two in a row, or after a letter with no other form;
 * - half of a surrogate pair, which is no character.
 *
 * What people write is none of these: the marks, joiners and isolates beside a script written from right to left, a
 * picture with its selector, the form a name's own character takes.
 */
export function hidesText(text: string): boolean {
  let before = 0; // the character before this one
  let fromTheRight = false; // the last letter was written from right to left
  let alone = false; // a mark that turns the order had none before it, and none has come since
  for (let i = 0; i < text.length; i++) {
    const unit = text[i]!;
    const c = text.codePointAt(i)!;
    if (c > 0xffff) i++;
    const plain = c === 0x09 || c === 0x0a || (c === 0x0d && text[i + 1] === "\n"); // a tab, and a line's end
    if ((c < 0x20 && !plain) || (c >= 0x7f && c <= 0x9f)) return true;
    if (c === 0x202d || c === 0x202e || (c >= 0xfff9 && c <= 0xfffb) || (c >= 0xd800 && c <= 0xdfff)) return true;
    if (isSelector(c)) {
      const chooses = before >= 0x1000 || c === 0xfe0e || c === 0xfe0f; // text or picture: a stray one is left behind often, and says one thing
      if (isSelector(before) || !chooses) return true;
    } else if (c >= 0xe0000 && c <= 0xe0fff) return true;
    if (c === 0x0a || c === 0x2029) {
      if (alone) return true;
      fromTheRight = false;
    } else if (TURNS.test(unit)) alone ||= !fromTheRight;
    else if (FROM_THE_RIGHT.test(unit)) {
      fromTheRight = true;
      alone = false;
    } else if (FROM_THE_LEFT.test(unit)) {
      if (alone) return true;
      fromTheRight = false;
    }
    before = c;
  }
  return alone;
}

/** What a screen shows nothing for: white space, and the characters Unicode says to ignore that {@link hidesText} lets by. */
const UNSEEN = /[\s\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u2028-\u202f\u205f-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff0-\ufff8\ufffc]|\ud82f[\udca0-\udca3]|\ud834[\udd73-\udd7a]/g;

/** Whether a screen would show nothing of a text at all. */
export const showsNothing = (text: string): boolean => text.replace(UNSEEN, "").length === 0;

/** A number's digits and where its point stands, written one way: `1.10`, `1.1` and `11e-1` are one. Any zero is `0`. */
function decimal(written: string): string {
  const [, sign, whole, part = "", power = "0"] = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(written)!;
  const all = whole! + part;
  let from = 0;
  let to = all.length;
  while (from < to && all[from] === "0") from++;
  while (to > from && all[to - 1] === "0") to--;
  return from === to ? "0" : `${sign}${all.slice(from, to)}e${Number(power) - part.length + (all.length - to)}`;
}

/** Whether JavaScript holds a number as it is written, and so shows the number the text says. */
function holdsNumber(written: string): boolean {
  if (written.length > LONGEST_NUMBER) return false;
  const n = Number(written);
  return Number.isFinite(n) && decimal(written) === decimal(String(n));
}

export type JsonReading = { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly fault: string };

const fault = (why: string): JsonReading => ({ ok: false, fault: why });

/** Read a JSON text whose value is what its text says, or say why it is not one. Out of memory for a moment, it throws the runtime's own error. */
export function readJsonText(text: string): JsonReading {
  // Walked before it is parsed: a parser that walks by recursion must never be given more levels than this.
  const open: { readonly names: Set<string> | null; naming: boolean }[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    const top = open[open.length - 1];
    if (c === '"') {
      const from = i++;
      while (i < text.length && text[i] !== '"') i += text[i] === "\\" ? 2 : 1;
      let said: string;
      try {
        said = JSON.parse(text.slice(from, i + 1)) as string;
      } catch (e) {
        rethrowIfOutOfRoom(e);
        return fault("it is not JSON");
      }
      if (hidesText(said)) return fault("a text in it hides or turns round what it says");
      if (top !== undefined && top.names !== null && top.naming) {
        top.naming = false;
        if (top.names.has(said)) return fault("a name comes twice in one object, and two readers would take two values");
        top.names.add(said);
      }
    } else if (c === "{" || c === "[") {
      if (open.length === DEEPEST_JSON) return fault(`it nests deeper than ${DEEPEST_JSON} levels`);
      open.push({ names: c === "{" ? new Set() : null, naming: c === "{" });
    } else if (c === "}" || c === "]") open.pop();
    else if (c === ",") {
      if (top !== undefined && top.names !== null) top.naming = true;
    } else if (c === "-" || (c >= "0" && c <= "9")) {
      const from = i;
      while (i + 1 < text.length && /[-+.0-9eE]/.test(text[i + 1]!)) i++;
      const written = text.slice(from, i + 1);
      if (/^-?\d+(\.\d+)?([eE][+-]?\d+)?$/.test(written) && !holdsNumber(written)) return fault("a number in it is not one JavaScript holds as written");
    } else if (c === "\r" && text[i + 1] !== "\n") return fault("a line in it ends so that a terminal writes the next one over it"); // between members, where JSON allows no other a terminal obeys
  }
  try {
    return { ok: true, value: JSON.parse(text) };
  } catch (e) {
    rethrowIfOutOfRoom(e);
    return fault("it is not JSON");
  }
}
