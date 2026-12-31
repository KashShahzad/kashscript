/**
 * KS-B2's seam for a runtime that has no room for a moment: one ask for memory is refused with the runtime's own error,
 * and every other one is given. Nothing of the machine's memory is used up: the makers of bytes, of text and of JSON are
 * wrapped for the length of one call, and put back.
 */

/** One ask a call made for room, in the words of what it asked. */
const ASKS: readonly (readonly [object, string])[] = [
  [TextDecoder.prototype, "decode"],
  [TextEncoder.prototype, "encode"],
  [globalThis, "atob"],
  [globalThis, "btoa"],
  [JSON, "parse"],
  [JSON, "stringify"],
];

export interface Refused {
  /** How often the call asked for room, up to its end. */
  readonly asked: number;
  /** What came of it, as text: what it answered, or how it threw an error of its own. */
  readonly said: string;
  /** It threw the very error the runtime had refused it with. */
  readonly itself: boolean;
}

/** An answer, or an error, as a text that two runs can be compared by. */
function asText(value: unknown): string {
  if (value instanceof Error) return `threw ${value.name}${"code" in value ? ` ${String((value as { code?: unknown }).code)}` : ""}: ${value.message}`;
  return (
    JSON.stringify(value, (_k, v: unknown) => (v instanceof Uint8Array ? `bytes:${Buffer.from(v).toString("hex")}` : v instanceof Map ? [...v] : typeof v === "bigint" ? `${v}n` : v === undefined ? "undefined" : v)) ?? String(value)
  );
}

/** Run a call where the `nth` ask for room is refused, by the words given; 0 refuses none. */
export async function refusing(nth: number, call: () => unknown, refusal: () => unknown = () => new RangeError("Out of memory")): Promise<Refused> {
  let asked = 0;
  let given: { readonly error: unknown } | null = null;
  const room = (): void => {
    asked++;
    if (asked !== nth) return;
    given = { error: refusal() };
    throw given.error;
  };
  const undo: (() => void)[] = [];
  const instead = (holder: object, name: string, made: (real: never) => unknown): void => {
    const h = holder as Record<string, unknown>;
    const real = h[name];
    h[name] = made(real as never);
    undo.push(() => void (h[name] = real));
  };
  instead(globalThis, "Uint8Array", (real: Uint8ArrayConstructor) => {
    const asking: Uint8ArrayConstructor = new Proxy(real, {
      construct(bytes, args, self) {
        room();
        return Reflect.construct(bytes, args, self === asking ? bytes : self) as object;
      },
    });
    return asking;
  });
  for (const [holder, name] of ASKS) {
    instead(holder, name, (real: (...args: unknown[]) => unknown) => function (this: unknown, ...args: unknown[]): unknown {
      room();
      return real.apply(this, args);
    });
  }
  let end: { readonly value: unknown } | { readonly error: unknown };
  try {
    end = { value: await call() };
  } catch (error) {
    end = { error };
  } finally {
    for (const back of undo) back();
  }
  const itself = given !== null && "error" in end && Object.is(end.error, (given as { readonly error: unknown }).error);
  return { asked, said: "error" in end ? asText(end.error) : asText(end.value), itself };
}

export interface Walk {
  /** How many asks for room the call makes where none is refused. */
  readonly asks: number;
  /** At how many of them the runtime's own error came through as itself. */
  readonly through: number;
  /** Every other answer than the one with room, each once: what a caller would take for the record's. */
  readonly untrue: readonly string[];
}

/** Refuse each ask of a call in turn, one a run, and say what else than the truth it answered. */
export async function refusedInTurn(call: () => unknown, tell: (said: string) => string = (s) => s, refusal?: () => unknown): Promise<Walk> {
  const { asked: asks, said: truth } = await refusing(0, call);
  let through = 0;
  const untrue = new Set<string>();
  for (let nth = 1; nth <= asks; nth++) {
    const r = await refusing(nth, call, refusal);
    if (r.itself) through++;
    else if (r.said !== truth) untrue.add(tell(r.said));
  }
  return { asks, through, untrue: [...untrue] };
}

/** Each call by its name, with one ask refused in turn: what it answered that is not so, or that the walk showed nothing. An empty object is what a test wants (KS-B3). */
export async function untrueOf(calls: Readonly<Record<string, () => unknown>>, tell: (said: string) => string = (said) => said.slice(0, 200)): Promise<Record<string, readonly string[]>> {
  const out: Record<string, readonly string[]> = {};
  for (const [name, call] of Object.entries(calls)) {
    const walk = await refusedInTurn(call, tell);
    if (walk.untrue.length > 0) out[name] = walk.untrue;
    else if (walk.asks === 0 || walk.through === 0) out[name] = [`of ${walk.asks} asks refused, none came through`];
  }
  return out;
}
