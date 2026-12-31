/**
 * An Ed25519 key service that takes a new nonce for every signature, as a hedged signer does. RFC 8032 takes the nonce
 * from the key and the message, so WebCrypto gives one key's signature over one text the same bytes each time; a service
 * that adds randomness gives other bytes each time, and each of them checks under the same key (§5.1.7). For tests only:
 * slow, and in no way constant in time.
 */

const P = 2n ** 255n - 19n;
/** The order of the base point (RFC 8032 §5.1). */
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const mod = (a: bigint, m: bigint): bigint => ((a % m) + m) % m;

function power(base: bigint, exponent: bigint): bigint {
  let [b, out] = [mod(base, P), 1n];
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) out = mod(out * b, P);
    b = mod(b * b, P);
  }
  return out;
}
const inverse = (a: bigint): bigint => power(a, P - 2n);
const D = mod(-121665n * inverse(121666n), P);

/** A point as (X, Y, Z), its x being X/Z and its y Y/Z. */
type Point = readonly [bigint, bigint, bigint];
function add([x1, y1, z1]: Point, [x2, y2, z2]: Point): Point {
  const z = mod(z1 * z2, P);
  const zz = mod(z * z, P);
  const [xx, yy] = [mod(x1 * x2, P), mod(y1 * y2, P)];
  const dxy = mod(D * mod(xx * yy, P), P);
  const cross = mod((x1 + y1) * (x2 + y2) - xx - yy, P);
  const [f, g] = [mod(zz - dxy, P), mod(zz + dxy, P)];
  return [mod(z * f * cross, P), mod(z * g * (yy + xx), P), mod(f * g, P)];
}

/** The base point (RFC 8032 §5.1). */
const B: Point = [
  15112221349535400772501151409588531511454012693041857206046113283949847762202n,
  46316835694926478169428394003475163141307993866256225615783033603165251855960n,
  1n,
];

function times(n: bigint, point: Point): Point {
  let [out, p]: [Point, Point] = [[0n, 1n, 1n], point];
  for (let k = n; k > 0n; k >>= 1n) {
    if (k & 1n) out = add(out, p);
    p = add(p, p);
  }
  return out;
}

const readLe = (bytes: Uint8Array): bigint => bytes.reduceRight((n, b) => (n << 8n) | BigInt(b), 0n);
const writeLe = (n: bigint): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => Number((n >> BigInt(8 * i)) & 255n));
const sha512 = async (...parts: readonly Uint8Array[]): Promise<Uint8Array> =>
  new Uint8Array(await crypto.subtle.digest("SHA-512", Buffer.concat(parts)));

function encode([x, y, z]: Point): Uint8Array {
  const zi = inverse(z);
  const out = writeLe(mod(y * zi, P));
  if (mod(x * zi, P) & 1n) out[31]! |= 0x80;
  return out;
}

/** This key's signature over a message, with a nonce drawn anew. */
export async function hedgedSignature(message: Uint8Array, seed: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array> {
  const scalar = (await sha512(seed)).slice(0, 32);
  scalar[0]! &= 0xf8;
  scalar[31] = (scalar[31]! & 0x7f) | 0x40;
  const nonce = mod(readLe(crypto.getRandomValues(new Uint8Array(64))), L);
  const r = encode(times(nonce, B));
  const s = mod(nonce + mod(readLe(await sha512(r, publicKey, message)), L) * readLe(scalar), L);
  return new Uint8Array([...r, ...writeLe(s)]);
}
