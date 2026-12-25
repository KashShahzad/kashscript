/**
 * The only way out, and the guard in front of it.
 *
 * Nothing that could link one relationship to another leaves the device
 * (d41; d47(g)): not the hardware root's public key, not another place's key
 * or mailbox token, not a copy key shown elsewhere. Every request passes a
 * guard that knows every identifier the wallet holds and refuses — before
 * sending — any request carrying one it was not built to carry. The guard
 * reads inside form fields and base64url segments (JWTs, SD-JWTs), not just
 * the raw text. It is the second line: requests are built from one
 * relationship's keys in the first place.
 *
 * The real transport sends no cookies, no referrer, caches nothing and follows
 * no redirect — a redirect could carry a request to a third party. There is no
 * push token, install id or account id anywhere in this package: a shared push
 * token would let a relay link a person's relationships, so the component
 * takes none. A relay reaches a person through one mailbox token per relationship.
 */

import { base64UrlToBytes, utf8Decode } from "./crypto/bytes";
import { WalletError } from "./errors";
import type { HttpRequest, HttpResponse, Transport } from "./platform";

/**
 * Whether an answer came from another page than the one asked, as far as the runtime says. Two readers of addresses may
 * write one path in two ways, so a path is compared by what its percent signs encode.
 */
function redirected(asked: string, res: Response): boolean {
  if (res.redirected === true) return true;
  if (!res.url) return false;
  const page = (address: string): string => {
    const { origin, pathname } = new URL(address);
    return origin + pathname.replace(/%([0-9A-Fa-f]{2})/g, (_, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
  };
  return page(res.url) !== page(asked);
}

/**
 * `fetch` with no cookies, referrer, cache or redirects. Some runtimes follow a redirect whatever they are told, React
 * Native's among them: what answers then is another page, or another party, and is no answer to this request.
 */
export function fetchTransport(fetchImpl: typeof fetch = globalThis.fetch): Transport {
  return async (req) => {
    const res = await fetchImpl(req.url, {
      method: req.method,
      headers: { ...req.headers },
      ...(req.body !== null ? { body: req.body } : {}),
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      cache: "no-store",
    });
    if (redirected(req.url, res)) throw new Error("the request was redirected");
    const retryAfter = res.headers.get("retry-after");
    return { status: res.status, text: await res.text(), ...(retryAfter !== null ? { retryAfter } : {}) };
  };
}

/** Everything a request is read as: the raw text, form fields decoded, base64url segments decoded. */
export function readings(req: HttpRequest): string {
  const parts = [req.url, JSON.stringify(req.headers), req.body ?? ""];
  const text = parts.join("\n");
  const decoded: string[] = [];
  try {
    decoded.push(decodeURIComponent(text.replace(/\+/g, " ")));
  } catch {
    /* not percent-encoded */
  }
  for (const seg of (text + "\n" + decoded.join("\n")).split(/[^A-Za-z0-9_-]+/)) {
    if (seg.length < 16) continue;
    try {
      const t = utf8Decode(base64UrlToBytes(seg));
      if (t !== null && /^[\x09\x0a\x0d\x20-\x7e]*$/.test(t)) decoded.push(t);
    } catch {
      /* not base64url */
    }
  }
  return [text, ...decoded].join("\n");
}

export interface Identifiers {
  /** Every identifier the wallet holds, in every encoding it could appear in. */
  readonly all: readonly string[];
}

/**
 * Send one request, allowed to carry only `allow`. Throws before sending if it
 * carries any other identifier the wallet holds, if it is not https, or if
 * there is no transport.
 *
 * `onSending` runs once every check has passed, just before the transport is
 * given the request (TM-29w, ADR-0047 §8): what the request carries counts as
 * gone from then, whatever comes back, or if nothing does. A request refused
 * before sending never runs it, and one it fails is not sent.
 */
export async function guardedSend(
  transport: Transport | null,
  req: HttpRequest,
  identifiers: Identifiers,
  allow: readonly string[],
  onSending?: () => Promise<void>,
): Promise<HttpResponse> {
  if (!req.url.startsWith("https://")) throw new WalletError("NOT_HTTPS", req.url);
  const allowed = new Set(allow);
  const text = readings(req);
  const leaked = identifiers.all.find((id) => id.length >= 16 && !allowed.has(id) && text.includes(id));
  if (leaked !== undefined) throw new WalletError("IDENTIFIER_LEAK", `the request to ${new URL(req.url).origin} carried an identifier from another relationship`);
  if (transport === null) throw new WalletError("OFFLINE");
  if (onSending !== undefined) await onSending();
  try {
    return await transport(req);
  } catch (e) {
    throw new WalletError("SEND_FAILED", e instanceof Error ? e.message : String(e));
  }
}
