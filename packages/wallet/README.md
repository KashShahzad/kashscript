# @kashscript/wallet

The wallet component: records held on the holder's own device, with **keys first and no account**. It receives records, holds them sealed and deletes them at expiry for real, answers a request with one yes and never the data, accepts a receipt with the person's own signatures, keeps the holder's own log, checks anyone's receipt offline, and exports everything as one documented file. Apache-2.0: holding, presenting and checking are free, and a stranger can build a competing wallet from [the spec](../../specs/wallet.md) and [the holder contract](../../specs/holder-contract.md).

> **On 2026-12-25, before `0.1.0-alpha.18` was published, npm held `0.1.0-alpha.16` under `alpha` and `0.1.0-alpha.6` under `latest`, with `0.1.0-alpha.12` and `0.1.0-alpha.13` deprecated** `[v 12-25, npm view]`. `npm view @kashscript/wallet dist-tags` says what it holds now.
>
> - A door's decision is kept (TM-29i, `0.1.0-alpha.12`).
> - A door's request is signed (TM-29r, `0.1.0-alpha.13`). So `doors` offers a door's copy only to a request that door signed, and sends it only to the `response_uri` its signature covers. An unsigned request is answered with no copy kept as a door's.
> - **The ask path holds too** (TM-29w, `0.1.0-alpha.14`). A request object must be typed and name nothing in `crit`, and an ask under `decentralized_identifier:` is refused. A verifier's kept copies go only to a request whose signature was checked under its own identifier. Every other ask gets fresh copies. The yes sends only a view the wallet made, unchanged since. A copy is the door's, or the verifier's, once the send has begun (`SEND_UNCONFIRMED` if no 2xx comes back). A door's decision is waited for 30 days from the yes, the founder's number. A copy's key is named before it is made, and its proof names the key by `jwk`. **In `0.1.0-alpha.14`, two yeses at once can still show one copy to two parties, a keep choice is kept as the app hands it back, two tabs over one store can end each other's waiting decisions, and two wallets made over one phone's store are two runs.** `0.1.0-alpha.16` closes all four.
>
> **`0.1.0-alpha.18`** (KS-W2) carries `0.1.0-alpha.17` (KS-W1), which was not published by itself. It needs `@kashscript/attest` `0.3.0-alpha.13` and `@kashscript/predicate` `0.3.0-alpha.15`. What a caller does differently from `0.1.0-alpha.17`:
>
> - **Accept a receipt through the wallet's own call** (KS-W2): `countersign.open`, `accept`, `signed` and `send`, below and in `specs/wallet.md` §6. An app that reached inside the wallet for this gives up its reach, and its own checks of the signatures, the window, the digest and what was signed before: they are in the call. What stays the app's is to decode the link it was given, to show the view whole and each text by itself in its own direction, to see that the requester and the words are the ones it expects, to ask the person about the switch, and to post `body` where the request names no address, which is every request today.
> - **On an older wallet the call is not there.** An app that may meet one asks `typeof wallet.countersign?.accept === "function"`.
> - **A list of every error code** gains twelve: `SUBJECT_INVALID`, `STATEMENT_REFUSED`, `REQUEST_SIGNATURE_INVALID`, `SUBJECT_SIGNATURE_INVALID`, `SUBJECT_NOT_THEIRS`, `SUBJECT_MISMATCH`, `REQUEST_WINDOW_TOO_LONG`, `REQUEST_NOT_YET_VALID`, `REQUEST_EXPIRED`, `ALREADY_COUNTERSIGNED`, `NOWHERE_TO_SEND`, `ACCEPTANCE_UNCONFIRMED`. Each has its sentence.
> - **An app that writes the whole copy itself** adds one line: `notProvenAccept`. One that overrides some of it changes nothing.
> - **`check` answers `practice: true` in two cases more:** a signer a pinned list puts at grade 0, whose words already said so, and a receipt this wallet's own practice keys accepted.
> - **A record's local note may hold `sent`** (`unconfirmed` or `confirmed`): an acceptance `countersign.send` posted. It is in no export.
> - **A call may end in the runtime's own error,** a `RangeError`, where the device had no memory left for a moment. It is no refusal and says nothing of the request or the record: call again.
> - **Nothing to change, and true now:** a choice turned while a place's key is being made, or while the phone asks for a signature, is kept, and a thank-you can be used with a place whose receipt was accepted · a newer trust or status list is written before the older one goes · what is kept and cannot be read is said to be damaged (`VAULT_CORRUPT`), never taken for nothing.
>
> What a caller of `0.1.0-alpha.17` does differently from `0.1.0-alpha.16`:
>
> - **An export may leave something out, and says so** (KS-W1). `exportAll()` gives `leftOut`: each record or list that attest refuses today, by its slot or its own id, with attest's reasons. The rest leaves, where before one such record refused the whole file (`EXPORT_INVALID`). Show `copy.exportLeftOut` with the count when it is not empty. What is left out is still in the wallet.
> - **A record this device can't open no longer stops the others** (KS-W1). `records.list()` gives those that open, and `records.unreadable()` the slots of those that don't. While it names any, show `copy.recordsUnreadable` with the count. Only the person removes one (`records.remove(slot)`); never do it for them.
> - **The checker has one state more** (KS-W1): `not-yet`, a credential whose beginning has not come. Its words are `copy.checkNotYet`. A `switch` over `CheckState` needs the case.
> - **An app that writes the whole copy itself** adds three lines: `checkNotYet`, `exportLeftOut`, `recordsUnreadable` (KS-W1). One that overrides some of it changes nothing.
> - **A yes may be refused because time passed** (KS-W1). A copy that ended after its request was opened is not sent (`NOT_ANSWERABLE`): open the request again.
> - **A transport you write yourself** may hand back `retryAfter`, the answer's `Retry-After` as it was written (KS-W1). Without it a busy desk is asked again as before. In a browser the header is there only where the desk exposes it.
> - **The phone's unzipper is this package's own** (KS-W1). `fflate` is no longer a dependency: an app that used it through this package adds its own. `expoInflate` takes a second argument, the most it may unpack, and refuses whatever zlib refuses.
> - **Nothing to change, and true now** (KS-W1): what is kept is the bare artifact, and a record kept before with members nobody signed still lists, shows and exports, under the id attest gives it now · a file an earlier version exported is brought in the same way · `exp` and `nbf` are read as attest reads them, a fraction too · a handoff's record that attest refuses is refused at the handoff · a stranger's value of another kind is a refusal in words, never a `TypeError` · a keep of several records is all or nothing · an own-word key and a place's own key are named before they are made, so an app stopped in between leaves none that nothing names · a second copy of this code in one page is told `OPEN_ALREADY`, never that another tab is open.
>
> What a caller of `0.1.0-alpha.16` does differently from `0.1.0-alpha.14` (TM-29x, then TM-29y; `0.1.0-alpha.15` was never published):
>
> - **Close a wallet before you make another over its store** (TM-29y): `await wallet.close()`, at sign-out or at a test's end. From then on every call is refused with `CLOSED` (*"Your wallet was closed. Close the app and open it again, or reload the page."*). A write already begun lands first, the key is wiped, and the hold on the store is given back. `close()` again returns the first call's promise. `lock()` is unchanged: a locked wallet unlocks again, and a closed one never does.
> - **On a phone, make the wallet once and keep it** (TM-29y). `createExpoWallet` now holds the app's store until the app's process ends or `close()` gives it back. A second wallet made while the first is open throws `OPEN_ALREADY` and touches nothing. It means this app made its wallet before and has not closed it: use the one you made, or close it first. If the app has lost hold of the one it made, show the sentence (*"Your wallet is already open here. Close the app and open it again, or reload the page."*): a wallet dropped without `close()` keeps the hold until the process ends. Pass no `native` in an app: it is an option for tests, and a module passed there is held as a store of its own, even the app's own module, so it would open beside the wallet made without it.
> - **On the web, a second tab never opens** (TM-29x). The tab holds its store for the life of the page by a Web Lock. `createWebWallet` in a second tab throws `OPEN_ELSEWHERE`. Show its sentence (the copy's `openInAnotherTab`: *"Your wallet is open in another tab: use it there, or close that tab and reload this one."*) and do nothing else. A second wallet in the same page is refused as `OPEN_ALREADY`, in the words above, since no other tab need be open; once the first is closed, the page opens it again with no reload. In a browser without the Web Locks API it throws `RUNTIME_UNSUPPORTED`. Tests pass `locks` (`PracticeLocks` from `/headless` is a stand-in), since Bun has no `navigator.locks`.
> - **Every web wallet also takes the origin's one lock name** (TM-29y): `STORE_LOCK` from `/web`, shared when its backend names its own `lockName` (then that name too, exclusive), and exclusive when it names none. So a backend that names no lock never opens beside a wallet of the origin that is open, in another tab or the same page. A backend you write over a store another backend opens must still name the same `lockName`, and a wrapper of a backend copies it: two names over one store are two locks (`specs/wallet.md` §9). Never begin a name with `-`.
> - **A busy desk at a door's yes is a wait** (TM-29y). When the desk's nonce endpoint answers 408, 429 or 5xx, `doors.send`'s `decision` is now `waiting`, as it was already for a busy credential endpoint; before, it was refused. `receive.resume()` collects it, within 30 days of the yes.
> - **A second yes at once may be refused** (TM-29x). Of two sends at once that would carry the same copy (two asks, or an ask and a door), the second gets `NOT_ANSWERABLE` before anything is sent. Its words say nothing was sent and to open the request again. Opened again, the request offers another copy.
> - **Hand `receive.keep` and `receive.discard` the `pending` the wallet gave you** (TM-29x; from `receive.accept`, `doors.send` or `receive.resume`). The wallet keeps its own text of it, and keeps or removes only what that text says. A copy of it (serialised and read back, say) names the same choice by its copy keys, and nothing else in it is read. A choice with no copy key (a handoff whose records are all bound to the place's own key, such as a work record) is named by a copy only when the copy is unchanged. A pending that names no open choice is refused with `CHOICE_ENDED`, and nothing is kept, written or removed. That covers a choice that ended (its 30 days, or the run that made it closed), one already kept or discarded, and one this wallet did not make. Settle each choice once.
> - **The headless wallet:** `reopen()` is the app closed and opened again (since TM-29y it closes the wallet before it, which then refuses every call), and `anotherTab()` is a second tab beside a live first, which is refused.
> - **Nothing to change, and true now** (TM-29y): a door's decision is logged before it is held, so a log line the device refuses holds nothing, and a keep tried again keeps it with one line; an import merges the log before it holds; a door's send refused before it leaves removes the key it made for the person's own word; a handoff's copy keys are named in a sealed entry before they are made, so those of a handoff the app stopped part way are cleared at the next `receive.resume()`, which says nothing of them; an export leaves out the keys of a keep choice still open; and a write that `lock()` lands in is sealed under the vault's key (before, with a random source that waits, such as the headless mode's, it was sealed under the wiped key, 32 zero bytes). Since TM-29y's fresh read, in the same version: a `receive.resume()` that lands while a handoff or a door's decision is beginning leaves it alone; a copy's mark is one write under the record's own key, so an app stopped while it is written never leaves a record that no list can open; a `records.list()` while a record is being kept never removes it; and a read that `lock()` lands in is refused as `LOCKED`.
>
> What stays open is in `specs/wallet.md` §9. `bun add @kashscript/wallet@alpha` installs the newest published prerelease. The native half (Swift, Kotlin) compiles in an app's development build, not here. Recovery with helpers is built (PL-2) and proven in the headless mode, not on a phone. Nothing has run with a person.

```ts
import { createExpoWallet } from "@kashscript/wallet/expo";     // a phone: the secure chip
import { createWebWallet } from "@kashscript/wallet/web";       // a browser: weaker, and labelled so
import { createHeadlessWallet } from "@kashscript/wallet/headless"; // practice runs only

const wallet = await createExpoWallet({ pinnedPublishers: [PUBLISHER_DID] });
await wallet.unlock();                                   // one face, fingerprint or screen-lock prompt

await wallet.proof.set(place, "on", "The café");          // asked once per place; never pre-ticked
const view = await wallet.receive.open(scannedOffer);    // built on OpenID4VCI 1.0, pre-authorized
await wallet.receive.accept(view);

const ask = await wallet.present.open(scannedRequest);   // built on OpenID4VP 1.0; the ask checked first
await wallet.present.yes(ask);                           // or: wallet.present.no(ask) — sends nothing

const door = await wallet.doors.open(scannedDoorRequest); // a door's rule, checked first: the checklist
const sent = await wallet.doors.send(door);              // on the person's yes; or wallet.doors.no(door)
sent.decision;                                           // the door's decision, kept as that door's one copy — or waiting
await wallet.receive.resume();                           // collects a decision a person made later; never by push

const receipt = await wallet.countersign.open(request, record); // a receipt to accept: checked, nothing signed
// show receipt.statement, .lines, .record.payload, .words and .notProven; ask about the switch while receipt.proof is "unset"
const accepted = await wallet.countersign.accept(receipt);      // on the person's yes; declining is not calling it
if (accepted.status === "signed") {
  if (accepted.sendsTo !== null) await wallet.countersign.send(accepted); // to the address the request itself signs
  else await postToTheIssuer(accepted.body);                    // yours: no request names an address yet
}

const file = await wallet.exportAll({ passphrase });     // keys only when asked, encrypted
wallet.lock();                                           // when the app goes to the background
await wallet.close();                                    // before another wallet is made over this store
```

**Conformance: none claimed.** It is *built on* OpenID4VCI 1.0 and OpenID4VP 1.0 and is **not conformant**: the OpenID Foundation's suites were run on 2026-10-10 and again on 2026-11-23, and the HAIP plans do not pass. It speaks the anonymous, pre-authorized profile, and since RW-16 it starts the authorization-code flow as far as a pushed authorisation request — with no wallet attestation, which the holder contract refuses, so HAIP's issuance plan stops there. It reads requests by reference, signed, and answers by `direct_post.jwt`; a request with no ask is not answered. Results and causes: `docs/conformance/2026-10-10` and `docs/conformance/2026-11-23` (the runs' logs, kept with the private archive).

**What it will not do.** The hardware root never signs a record — it has no sign method, and the chip's key types can't. A key never leaves the device in the clear. The switch never leaves the device. No push token, install id or account id travels with anything, and a guard refuses any request carrying one relationship's identifier to another. It holds no money, balance or card; a thank-you is a single note, never summed. No default word names the ecosystem, a member, or a word a person must learn.

**The Expo adapter** autolinks the `KashWalletRoot` native module (`ios/`, `android/`) and needs a development build. React Native has no WebCrypto: install one (react-native-quick-crypto lists every algorithm used) before creating the wallet — `checkRuntime()` names anything missing. The root needs a screen lock, and on Android, version 12 or later.

**The headless mode** runs the wallet's scenarios for the simulation: `bun run headless`.
