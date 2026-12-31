/**
 * A text's bytes: identity-core's one encoder, by the name this package's files know it by (not exported). It makes a
 * text whole at its end first, as this file did from KS-A1d to KS-B2: JSON can carry half a character, and a runtime's
 * own encoder may not answer for one there.
 */
export { encodeUtf8 as utf8 } from "@kashscript/identity-core";
