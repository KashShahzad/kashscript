/**
 * The words the component gives an app by default — plain English, every one
 * overridable. d44's test binds them: a person must be able to use a wallet
 * built on this without learning the name of the ecosystem, its members, its
 * programs, or words like "proof economy" and "standing". The wallet list of
 * the design language (d51) adds the technical words a person never needs.
 * `test/copy.test.ts` fails on any of them, here and in every error message.
 *
 * Placeholders are `{name}`; fill them with {@link fill}. Every state has
 * words — nothing here relies on a glyph or a colour to be understood.
 */

export interface Copy {
  readonly unlockPrompt: string;
  readonly rootHardware: string;
  readonly rootBrowser: string;
  readonly rootPractice: string;
  readonly rootNeedsScreenLock: string;
  readonly rootNeedsNewerSystem: string;
  readonly rootNoSecureChip: string;
  readonly switchQuestion: string;
  readonly switchYes: string;
  readonly switchNo: string;
  readonly switchNote: string;
  readonly askWhy: string;
  readonly askGoodFor: string;
  readonly askDeclineCosts: string;
  readonly askInLibrary: string;
  readonly askNotInLibrary: string;
  readonly askMissing: string;
  /** Beside the records a view's `fitting` names, where more than one would answer (RW-46). Never said where one would. */
  readonly chooseRecord: string;
  /** At a door, before sending: what happens to its decision if it hands one back (TM-29i). */
  readonly doorDecisionComesBack: string;
  /** At a door whose request is not signed, said first: nothing kept for a door is offered to it (TM-29r, ADR-0046 §5). */
  readonly doorNotSigned: string;
  /**
   * A door's decision that did not arrive within the days the wallet waits (`{days}`: 30, the founder's number), so the
   * wallet stopped waiting (TM-29w, ADR-0047 §3). It says nothing of the door: the desk may have had it ready, and the
   * app not been opened to collect it (narrowed by TM-29w's fresh read).
   */
  readonly doorDecisionNoAnswer: string;
  /** A door's decision the desk can no longer send back: its wait ended there (TM-29w, ADR-0047). */
  readonly doorDecisionEnded: string;
  /** A door's decision being collected when the app closed: its answer went with the app (TM-29w, ADR-0047 §4). */
  readonly doorDecisionNotArrived: string;
  /** A keep choice that ended before the person made it: the app closed first, or 30 days passed (TM-29w, ADR-0047 §3, §4). */
  readonly doorDecisionNotChosen: string;
  /** A door's decision that came, and that this device could not read within the days the wallet waits (KS-B3): out of memory, or without an algorithm. */
  readonly doorDecisionNotRead: string;
  readonly unlistedKeepQuestion: string;
  /**
   * A second tab over the same wallet, which does nothing else (TM-29x step 2, at the founder's answer of 2026-12-23).
   * The wallet in it never opens (`OPEN_ELSEWHERE`, whose message is this sentence by default).
   */
  readonly openInAnotherTab: string;
  readonly checkSignedByBoth: string;
  readonly checkOneSignature: string;
  readonly checkSigned: string;
  readonly checkDeviceOnly: string;
  readonly checkDoesntMatch: string;
  readonly checkExpired: string;
  /** KS-W1: signed, with a beginning that has not come. */
  readonly checkNotYet: string;
  readonly checkPractice: string;
  readonly checkListed: string;
  readonly checkUnlisted: string;
  /** What your list says they sign as — one per issuer class (KS-Q4). */
  readonly classSelfIssuer: string;
  readonly classCounterparty: string;
  readonly classAssessor: string;
  readonly classAccreditedBody: string;
  readonly classInsurer: string;
  /** How their key was shown to be theirs — one per grade, 0 to 3 (KS-Q4). */
  readonly grade0: string;
  readonly grade1: string;
  readonly grade2: string;
  readonly grade3: string;
  /** Your list names them and no longer counts them (KS-Q4). */
  readonly checkSuspended: string;
  readonly checkRemoved: string;
  readonly notProvenCountersigned: string;
  readonly notProvenSigned: string;
  readonly notProvenDeviceOnly: string;
  readonly notProvenOneSignature: string;
  /** KS-W2: said beside a request to accept a record, before the person signs. */
  readonly notProvenAccept: string;
  readonly thankYouNote: string;
  readonly thankYouUseWith: string;
  readonly signPrompt: string;
  readonly recoveryChooseHelpers: string;
  readonly recoveryReady: string;
  readonly recoveryUncovered: string;
  readonly recoveryNeedsCopy: string;
  readonly recoveryHelperQuestion: string;
  readonly recoveryWaiting: string;
  readonly recoveryDone: string;
  readonly recoveryShowPlace: string;
  readonly recoveryNotPeople: string;
  readonly backupExplain: string;
  readonly backupChipKeys: string;
  readonly exportWarn: string;
  /** KS-W1: said when an export left something out (`ExportResult.leftOut`). It is still in the wallet. */
  readonly exportLeftOut: string;
  /** KS-W1: said while `records.unreadable()` names any. */
  readonly recordsUnreadable: string;
  readonly importNoKeys: string;
  readonly practiceHeading: string;
}

export const DEFAULT_COPY: Copy = {
  unlockPrompt: "Unlock your records",
  rootHardware: "Your keys are kept in this phone's secure chip. Only your face, fingerprint or screen lock opens them.",
  rootBrowser: "Your keys are kept by this browser. A phone's secure chip keeps them better.",
  rootPractice: "Practice keys, kept in memory. Never use them for real records.",
  rootNeedsScreenLock: "Set a screen lock on this phone first. Your keys need it.",
  rootNeedsNewerSystem: "This phone's system is too old to keep your keys in its secure chip. You can still take part by text message or with a file.",
  rootNoSecureChip: "This phone has no secure chip to keep your keys in. You can still take part by text message or with a file.",
  switchQuestion: "Keep a record of what you do with {name}?",
  switchYes: "Keep a record",
  switchNo: "No record",
  switchNote: "You can change this any time. Saying no changes nothing else about your visit.",
  askWhy: "Why they ask: {why}",
  askGoodFor: "What a yes gets you: {goodFor}",
  askDeclineCosts: "Saying no costs only this: {goodFor}",
  askInLibrary: "This request matches the public list of requests.",
  askNotInLibrary: "This request isn't in your copy of the public list of requests.",
  askMissing: "You don't hold what this request needs.",
  chooseRecord: "More than one of your records fits. Which one do you mean?",
  doorDecisionComesBack: "If they send their decision back, it is kept with your records, and shown only to them.",
  doorNotSigned: "This request isn't signed, so the wallet can't check who sent it. Nothing kept for someone or already shown to someone is offered here, except records that can't be made into a fresh copy, and the list says which of those link.",
  doorDecisionNoAnswer: "The decision from {name} didn't arrive within {days} days, so the app stopped waiting for it. Nothing of it was kept.",
  doorDecisionEnded: "{name} can no longer send its decision back. Nothing of it was kept.",
  doorDecisionNotArrived: "The decision from {name} didn't arrive before the app closed. Nothing of it was kept.",
  doorDecisionNotChosen: "The choice whether to keep the decision from {name} ended before you made it, so it wasn't kept.",
  doorDecisionNotRead: "The decision from {name} arrived, and this device couldn't read it within {days} days. Nothing of it was kept.",
  unlistedKeepQuestion: "This came from {name}, who isn't on your list of known senders. Keep it anyway?",
  openInAnotherTab: "Your wallet is open in another tab: use it there, or close that tab and reload this one.",
  checkSignedByBoth: "Signed by both sides.",
  checkOneSignature: "One signature so far. It isn't proof until both sides sign.",
  checkSigned: "Signed by {name}. One signature is a claim by its signer.",
  checkDeviceOnly: "Signed only by the holder's own device.",
  checkDoesntMatch: "Doesn't match. It was changed, or the signature is wrong.",
  checkExpired: "Expired.",
  checkNotYet: "Signed, but not valid yet. It starts later.",
  checkPractice: "Practice. Not a real-world fact.",
  checkListed: "From {name}, who is on your list of known senders.",
  checkUnlisted: "From someone who isn't on your list of known senders.",
  classSelfIssuer: "Your list says they sign for their own work.",
  classCounterparty: "Your list says they sign as the other side of the work.",
  classAssessor: "Your list says they sign as an independent assessor.",
  classAccreditedBody: "Your list says they sign as an accredited body.",
  classInsurer: "Your list says they sign as an insurer.",
  grade0: "Their key was a one-time key, for practice only.",
  grade1: "Their key was a passkey made on their own site, after a one-time code.",
  grade2: "Their key is held on their own device, by them alone.",
  grade3: "The organisation signs as itself.",
  checkSuspended: "Your list has paused {name} as a sender. What they sent isn't counted as from a known sender.",
  checkRemoved: "Your list has taken {name} off its known senders. What they sent isn't counted as from a known sender.",
  notProvenCountersigned: "This shows two independent sides signed it at a time. It doesn't show that what it says is true, or that nothing was left out.",
  notProvenSigned: "This shows who signed it. It doesn't show that anyone else agrees.",
  notProvenDeviceOnly: "This shows a device signed it. No one else vouches for it.",
  notProvenOneSignature: "Only one side has signed. It isn't proof of anything yet.",
  notProvenAccept: "Signing shows that you accepted these words, and when. It doesn't show that they are who you think, that what they wrote is true, or that your answer reached them.",
  thankYouNote: "{value}. From {name}.",
  thankYouUseWith: "Use it with {name} by {date}.",
  signPrompt: "Sign with your key for this place",
  recoveryChooseHelpers: "If you lose this phone, people you trust can help you get your keys back. Choose at least two, who don't share a home or a phone with you. More than half of them must agree.",
  recoveryReady: "{need} of your {count} helpers can bring your keys back on a new phone.",
  recoveryUncovered: "{n} of your places aren't covered yet. Meet a helper to add more.",
  recoveryNeedsCopy: "Keep a copy of your records somewhere other than this phone. Helpers bring back your keys, not your records.",
  recoveryHelperQuestion: "{name} says they lost their phone. Only say yes if you've spoken to them yourself and their screen shows {code}.",
  recoveryWaiting: "Waiting for {n} more helper.",
  recoveryDone: "Your keys are back. Each place sees your new key only if you show it.",
  recoveryShowPlace: "Show {name} that this is still you, from your old phone?",
  recoveryNotPeople: "Your phone can't tell whether two helpers are the same person. Choose different people.",
  backupExplain: "This saves your keys in the file, locked with a passphrase you choose. Anyone with the file and the passphrase can use your keys.",
  backupChipKeys: "{n} of your keys stay in this phone's secure chip and can't go in any file. If you lose the phone, your helpers bring them back.",
  exportWarn: "This file holds all your records and the separate name you use with each place. Keep it to yourself.",
  exportLeftOut: "{n} things couldn't be checked, so they aren't in this file. They're still in your wallet.",
  recordsUnreadable: "{n} of your records can't be opened on this device any more. The others aren't affected. If you saved a copy of your records, bring it in to get them back.",
  importNoKeys: "Your records are back. To use them with the places that gave them, you'll need your keys too.",
  practiceHeading: "practice run — not a real-world fact",
};

export function copyWith(overrides: Partial<Copy> = {}): Copy {
  return { ...DEFAULT_COPY, ...overrides };
}

/** Fill `{name}` placeholders. A missing value leaves the placeholder visible rather than guessing. */
export function fill(template: string, values: Readonly<Record<string, string>>): string {
  return template.replace(/\{(\w+)\}/g, (whole, key: string) => (key in values ? values[key]! : whole));
}
