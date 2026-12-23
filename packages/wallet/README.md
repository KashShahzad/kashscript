# @kashscript/wallet

The wallet component: records held on the holder's own device, with **keys first and no account**. It receives records, holds them sealed and deletes them at expiry for real, answers a request with one yes and never the data, keeps the holder's own log, checks anyone's receipt offline, and exports everything as one documented file. Apache-2.0: holding, presenting and checking are free, and a stranger can build a competing wallet from [the spec](../../specs/wallet.md) and [the holder contract](../../specs/holder-contract.md).

> **On npm, `alpha` is `0.1.0-alpha.14` and `latest` is `0.1.0-alpha.6`; `0.1.0-alpha.12` and `0.1.0-alpha.13` are deprecated** `[v 12-23, npm view]`.
>
> - A door's decision is kept (TM-29i, `0.1.0-alpha.12`).
> - A door's request is signed (TM-29r, `0.1.0-alpha.13`). So `doors` offers a door's copy only to a request that door signed, and sends it only to the `response_uri` its signature covers. An unsigned request is answered with no copy kept as a door's.
> - **The ask path holds too** (TM-29w, `0.1.0-alpha.14`). A request object must be typed and name nothing in `crit`, and an ask under `decentralized_identifier:` is refused. A verifier's kept copies go only to a request whose signature was checked under its own identifier. Every other ask gets fresh copies. The yes sends only a view the wallet made, unchanged since. A copy is the door's, or the verifier's, once the send has begun (`SEND_UNCONFIRMED` if no 2xx comes back). A door's decision is waited for 30 days from the yes, the founder's number. A copy's key is named before it is made, and its proof names the key by `jwk`. **In `0.1.0-alpha.14`, two yeses at once can still show one copy to two parties, a keep choice is kept as the app hands it back, two tabs over one store can end each other's waiting decisions, and two wallets made over one phone's store are two runs.** This tree closes all four.
>
> This tree is **`0.1.0-alpha.16`, not published** (TM-29x, then TM-29y; `0.1.0-alpha.15` was never published). What a caller does differently from `0.1.0-alpha.14`:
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

const file = await wallet.exportAll({ passphrase });     // keys only when asked, encrypted
wallet.lock();                                           // when the app goes to the background
await wallet.close();                                    // before another wallet is made over this store
```

**Conformance: none claimed.** It is *built on* OpenID4VCI 1.0 and OpenID4VP 1.0 and is **not conformant**: the OpenID Foundation's suites were run on 2026-10-10 and again on 2026-11-23, and the HAIP plans do not pass. It speaks the anonymous, pre-authorized profile, and since RW-16 it starts the authorization-code flow as far as a pushed authorisation request — with no wallet attestation, which the holder contract refuses, so HAIP's issuance plan stops there. It reads requests by reference, signed, and answers by `direct_post.jwt`; a request with no ask is not answered. Results and causes: `docs/conformance/2026-10-10` and `docs/conformance/2026-11-23` (the runs' logs, kept with the private archive).

**What it will not do.** The hardware root never signs a record — it has no sign method, and the chip's key types can't. A key never leaves the device in the clear. The switch never leaves the device. No push token, install id or account id travels with anything, and a guard refuses any request carrying one relationship's identifier to another. It holds no money, balance or card; a thank-you is a single note, never summed. No default word names the ecosystem, a member, or a word a person must learn.

**The Expo adapter** autolinks the `KashWalletRoot` native module (`ios/`, `android/`) and needs a development build. React Native has no WebCrypto: install one (react-native-quick-crypto lists every algorithm used) before creating the wallet — `checkRuntime()` names anything missing. The root needs a screen lock, and on Android, version 12 or later.

**The headless mode** runs the wallet's scenarios for the simulation: `bun run headless`.
