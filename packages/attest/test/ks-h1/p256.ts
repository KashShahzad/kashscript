// KS-H1 — kept out of the public repository until the fixed versions were on npm (2026-12-05; KS-B2, step 8).
//
// P-256 arithmetic for these tests alone: keys that a signature verifies under and that nobody holds. An ECDSA signature
// does not cover the key it is checked with, so for any signature there is a second key that fits it, and for any point
// and any number there is a key they fit. Remade from WS-7's (Indorania, packages/ui/test/fixtures/p256.ts, 2026-12-02).
// Never used to sign anything, and never shipped.

const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const A = P - 3n;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
type Point = readonly [bigint, bigint];
const G: Point = [
  0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
];

const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;
function pow(base: bigint, exp: bigint, m: bigint): bigint {
  let r = 1n;
  let b = mod(base, m);
  for (let e = exp; e > 0n; e >>= 1n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
  }
  return r;
}
const inv = (a: bigint, m: bigint): bigint => pow(a, m - 2n, m);
const curve = (x: bigint): bigint => mod(x ** 3n + A * x + B, P);
const root = (x: bigint): bigint => pow(curve(x), (P + 1n) / 4n, P);

function add(p: Point | null, q: Point | null): Point | null {
  if (p === null) return q;
  if (q === null) return p;
  if (p[0] === q[0] && mod(p[1] + q[1], P) === 0n) return null;
  const l = p[0] === q[0] ? mod((3n * p[0] * p[0] + A) * inv(2n * p[1], P), P) : mod((q[1] - p[1]) * inv(mod(q[0] - p[0], P), P), P);
  const x = mod(l * l - p[0] - q[0], P);
  return [x, mod(l * (p[0] - x) - p[1], P)];
}
function mul(k: bigint, p: Point): Point | null {
  let r: Point | null = null;
  let q: Point | null = p;
  for (let n = mod(k, N); n > 0n; n >>= 1n) {
    if (n & 1n) r = add(r, q);
    q = add(q, q);
  }
  return r;
}

const num = (u: Uint8Array): bigint => BigInt(`0x${[...u].map((b) => b.toString(16).padStart(2, "0")).join("") || "0"}`);
const bytes32 = (n: bigint): Uint8Array => Uint8Array.from(n.toString(16).padStart(64, "0").match(/../g)!, (h) => Number.parseInt(h, 16));
const compressed = (p: Point): Uint8Array => Uint8Array.from([p[1] & 1n ? 3 : 2, ...bytes32(p[0])]);
async function digest(message: Uint8Array): Promise<bigint> {
  return mod(num(new Uint8Array(await crypto.subtle.digest("SHA-256", message as BufferSource))), N);
}

/** The key a signature (r, s) over hash z fits, given the point R whose x is r: r⁻¹(sR − zG). */
function fits(r: bigint, s: bigint, R: Point, z: bigint): Uint8Array {
  const point = mul(inv(r, N), add(mul(s, R), mul(N - z, G))!);
  if (point === null) throw new Error("no key fits");
  return compressed(point);
}

/** The other key this very signature (raw r‖s) over `message` verifies under. */
export async function twinOf(message: Uint8Array, raw: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array> {
  const r = num(raw.slice(0, 32));
  const s = num(raw.slice(32));
  const y = root(r);
  if (mod(y * y, P) !== curve(r)) throw new Error("r is not the x of a point (r ≥ p happens about once in 2^128)");
  const z = await digest(message);
  const found = [y, mod(-y, P)].map((yy) => fits(r, s, [r, yy], z));
  const own = publicKey.join();
  if (!found.some((k) => k.join() === own)) throw new Error("the signature does not fit the key it was made with");
  return found.find((k) => k.join() !== own)!;
}

/** A key and a raw signature that fit each other over `message`, made of a point and a number. Nobody holds the key. */
export async function fromNobody(message: Uint8Array, seed: string): Promise<{ readonly publicKey: Uint8Array; readonly raw: Uint8Array }> {
  let x = mod(num(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(seed) as BufferSource))), P);
  while (mod(root(x) ** 2n, P) !== curve(x)) x = mod(x + 1n, P);
  const r = mod(x, N);
  const s = 12345678901234567890n; // below n/2: the kernel's low-S rule holds
  return { publicKey: fits(r, s, [x, root(x)], await digest(message)), raw: Uint8Array.from([...bytes32(r), ...bytes32(s)]) };
}
