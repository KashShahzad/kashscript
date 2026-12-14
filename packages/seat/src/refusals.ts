/**
 * refusals.ts — the codes the device's own checks raise, each with its words in three languages (WS-10, 3 of 3).
 *
 * A host answers `{ error: { code, message } }`, its message English for developers. A page says a refusal in its
 * person's language from words it trusts: a code a part raises is declared, with its words, by the manifest that part's
 * publisher signs (`refusals`), so a host cannot reword one; and a code the device raises is here, so a page has its
 * words with no manifest and no host between. The seat names no act and no product; the Urdu and the Roman Urdu are
 * drafts for the founder.
 *
 * A code the device raises and a part raises too (a passkey's own checks, run by the host as well) is the device's, here:
 * a page looks in the manifests in force first, then here. A host's own tests may hold every code its parts raise to
 * its registries.
 */

/** The languages a refusal is said in. */
export type RefusalLanguage = "en" | "ur" | "ur-Latn";

/** Each code the device's own checks raise, by the key of its words. Several codes share one sentence. */
export const SEAT_REFUSALS: Readonly<Record<string, string>> = {
  "CHALLENGE_NOT_FOR_PART": "refusal.passkey-elsewhere",
  "CHALLENGE_SHAPE": "refusal.sign-in-again",
  "DAY_SHAPE": "refusal.day",
  "HEAD_NOT_HELD": "refusal.head-first",
  "HEAD_NOT_THIS_LEDGERS": "refusal.ledger-not-as-seen",
  "LEDGER_CHANGED": "refusal.ledger-not-as-seen",
  "LEDGER_SHORTER": "refusal.ledger-not-as-seen",
  "PASSKEY_ALG_REFUSED": "refusal.passkey-kind",
  "PASSKEY_CHALLENGE": "refusal.passkey-elsewhere",
  "PASSKEY_CREDENTIAL": "refusal.passkey-kind",
  "PASSKEY_KEY": "refusal.passkey-kind",
  "PASSKEY_MISSING": "refusal.passkey-missing",
  "PASSKEY_NOT_VERIFIED": "refusal.not-signed",
  "PASSKEY_NO_CREDENTIAL": "refusal.passkey-kind",
  "PASSKEY_ORIGIN": "refusal.passkey-elsewhere",
  "PASSKEY_OTHER": "refusal.passkey-other",
  "PASSKEY_RP": "refusal.passkey-elsewhere",
  "PASSKEY_SIGNATURE": "refusal.not-signed",
  "PASSKEY_UNREADABLE": "refusal.passkey-kind",
  "PASSKEY_WRONG_CEREMONY": "refusal.passkey-elsewhere",
  "ROW_NOT_WHAT_WAS_SIGNED": "refusal.ledger-not-as-seen",
  "SIGN_IN_NOT_FRESH": "refusal.sign-in-again",
  "SIGN_IN_SEAT": "refusal.passkey-other",
  // WS-11, 4 of 5: one touch adopted by a sibling establishment's device (signInWith).
  "STATEMENT_NOT_THIS_DEVICE": "refusal.sign-in-again",
  "STATEMENT_SHAPE": "refusal.sign-in-again"
};

/** The words of each key, in each language. */
export const SEAT_REFUSAL_WORDS: Readonly<Record<string, Readonly<Record<RefusalLanguage, string>>>> = {
  "refusal.passkey-elsewhere": {
    "en": "This passkey was asked for somewhere other than this business's own address. Open the business's address and use the passkey made there.",
    "ur": "یہ پاس کی اس کاروبار کے اپنے پتے کے علاوہ کہیں اور مانگی گئی۔ کاروبار کا پتہ کھولیں اور وہاں بنی پاس کی استعمال کریں۔",
    "ur-Latn": "Yeh passkey is karobar ke apne pate ke ilawa kahin aur mangi gayi. Karobar ka pata kholein aur wahan bani passkey istemal karein."
  },
  "refusal.passkey-kind": {
    "en": "This passkey is of a kind this system cannot check. Make a new one on this device, or use another device.",
    "ur": "یہ پاس کی ایسی قسم کی ہے جسے یہ نظام جانچ نہیں سکتا۔ اس آلے پر نئی بنائیں، یا کوئی اور آلہ استعمال کریں۔",
    "ur-Latn": "Yeh passkey aisi qism ki hai jise yeh nizam jaanch nahin sakta. Is aale par nayi banayein, ya koi aur aala istemal karein."
  },
  "refusal.passkey-missing": {
    "en": "The passkey gave nothing back: the request was cancelled or ran out of time. Try again.",
    "ur": "پاس کی نے کچھ واپس نہیں دیا: درخواست منسوخ ہو گئی یا وقت ختم ہو گیا۔ پھر کوشش کریں۔",
    "ur-Latn": "Passkey ne kuch wapas nahin diya: darkhwast mansookh ho gayi ya waqt khatm ho gaya. Phir koshish karein."
  },
  "refusal.passkey-other": {
    "en": "Another passkey answered than this seat's. Use the passkey this seat was made with.",
    "ur": "اس نشست کی پاس کی کے بجائے کسی اور پاس کی نے جواب دیا۔ وہ پاس کی استعمال کریں جس سے یہ نشست بنی تھی۔",
    "ur-Latn": "Is nishist ki passkey ke bajaye kisi aur passkey ne jawab diya. Woh passkey istemal karein jis se yeh nishist bani thi."
  },
  "refusal.not-signed": {
    "en": "The passkey's signature does not check, so nothing was recorded. Try again.",
    "ur": "پاس کی کا دستخط ثابت نہیں ہوتا، اس لیے کچھ درج نہیں ہوا۔ پھر کوشش کریں۔",
    "ur-Latn": "Passkey ka dastakhat saabit nahin hota, is liye kuch darj nahin hua. Phir koshish karein."
  },
  "refusal.sign-in-again": {
    "en": "Your sign-in is over, or too old for this. Sign in again with your passkey.",
    "ur": "آپ کا سائن ان ختم ہو چکا ہے، یا اس کام کے لیے پرانا ہے۔ اپنی پاس کی سے دوبارہ سائن ان کریں۔",
    "ur-Latn": "Aap ka sign in khatm ho chuka hai, ya is kaam ke liye purana hai. Apni passkey se dobara sign in karein."
  },
  "refusal.ledger-not-as-seen": {
    "en": "This business's ledger is not what this device saw before: something in it is missing or changed. Keep this device's copy and tell the owner. A stop is still taken.",
    "ur": "اس کاروبار کا لیجر ویسا نہیں جیسا اس آلے نے پہلے دیکھا تھا: اس میں سے کچھ غائب ہے یا بدلا ہوا ہے۔ اس آلے کی نقل سنبھال کر رکھیں اور مالک کو بتائیں۔ کام روکنا اب بھی قبول ہے۔",
    "ur-Latn": "Is karobar ka ledger waisa nahin jaisa is aale ne pehle dekha tha: is mein se kuch ghaib hai ya badla hua hai. Is aale ki naqal sambhal kar rakhein aur malik ko batayein. Kaam rokna ab bhi qabool hai."
  },
  "refusal.day": {
    "en": "That is not a day, as 2027-02-28.",
    "ur": "یہ دن نہیں، مثلاً 2027-02-28۔",
    "ur-Latn": "Yeh din nahin, maslan 2027-02-28."
  },
  "refusal.head-first": {
    "en": "This screen fell out of step with the ledger. Try again.",
    "ur": "یہ اسکرین لیجر سے ہم آہنگ نہیں رہی۔ پھر کوشش کریں۔",
    "ur-Latn": "Yeh screen ledger se hum aahang nahin rahi. Phir koshish karein."
  }
};

/** What the device says for a code it raises, in a language; null for a code that is not the device's. */
export function seatRefusalWords(code: string, lang: RefusalLanguage): string | null {
  if (!Object.prototype.hasOwnProperty.call(SEAT_REFUSALS, code)) return null;
  return SEAT_REFUSAL_WORDS[SEAT_REFUSALS[code]!]![lang];
}

/** A refusal's code: the one an error carries, or the one its message begins with (`CODE: …`); null when it has none. */
export function refusalCodeOf(e: unknown): string | null {
  if (typeof e === "object" && e !== null) {
    const code = (e as { readonly code?: unknown }).code;
    if (typeof code === "string" && /^[A-Z][A-Z0-9_]{2,63}$/.test(code)) return code;
  }
  const message = e instanceof Error ? e.message : typeof e === "string" ? e : "";
  return /^([A-Z][A-Z0-9_]{2,63}):/.exec(message)?.[1] ?? null;
}
