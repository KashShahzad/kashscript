# @kashscript/predicate — the rule engine for doors

**Apache-2.0. Pure and deterministic: no clock, no network, no model.** On npm under `alpha` (`bun add @kashscript/predicate@alpha`). A rule written, asked and decided, start to finish: [`examples/two-companies/`](../../examples/two-companies) (`desk.mjs`).

A door is anywhere someone decides on evidence (ECOSYSTEM d84). It publishes a **rule**; the person's side checks it first, **as a checklist and never a score**; the person sends a **packet** by choice, a copy per viewer; the desk checks it free and **routes** it; the **decision** comes back as a receipt the person keeps.

| Subpath | What it does |
|---|---|
| `@kashscript/predicate/rule` | `validateRule` (the floor: P4's second rule, node rules 10–11, d43 — and, since PY-5, no rule reads which items of a batch fell short, and a rule about a person reads nothing of a batch but its acceptance), `ruleHash`, `signRule` / `readRule` (DSSE, by the author), `signRuleRequest` (the door's request, signed: an OpenID4VP request object under `decentralized_identifier:` with the door's `did:key`, since TM-29r) / `openRuleRequest` (the person's side: derives the door's key on the device, checks the signature, reads only the signed claims), `ruleRequest` (the unsigned form, until wallet `0.2.0-alpha.0` refuses it), sealed thresholds for private rules |
| `@kashscript/predicate/checklist` | `checklist(rule, heldReceipts, {asOf, …})` — per criterion: **answered**, **missing** (and who the rule accepts), **own-word** or **sealed**. No number anywhere |
| `@kashscript/predicate/packet` | `buildPacket` (one `vp_token`: SD-JWT copies with KB-JWT, the person's own word, `kash-artifact` with its binding) and `checkPacket` (the desk's free, offline check) |
| `@kashscript/predicate/route` | `route` → `automatic-yes`, `not-yet` or `to-a-person`. **Never a refusal** |
| `@kashscript/predicate/decision` | `validateDecision`, `decisionFromRoute`, `decidePerson` (a named person, their seat's signature), `issueDecision` (SD-JWT VC to the person), `readDecision` |
| `@kashscript/predicate/dcql` | OpenID4VP 1.0 DCQL: claims path pointers, matching, a rule's whole `dcql_query` |
| `@kashscript/predicate/feel` | the FEEL subset — DMN literal expressions for counts, dates, sums and thresholds; exact decimals; refuses what it does not hold. 867 DMN TCK cases claimed, 1,006 refused, none wrong |
| `@kashscript/predicate/fixtures` | practice rules: hiring, internship credit, a CPD cycle, income — and one planted violation per refusal |

**One record counts once,** however many copies of it a person shows, on the checklist and at the desk. A rule that takes several receipts of one type reads each one's record id, or `validateRule` says `COUNTS_COPIES` ([`specs/rule.md`](../../specs/rule.md) §2.1 and §7; KS-A1e).

```ts
import { readRule, signRuleRequest, openRuleRequest, checklist, buildPacket, checkPacket, route, decisionFromRoute } from "@kashscript/predicate";

const rule = await readRule(signedRuleEnvelope);                  // verifies offline from its author's DID
const { request, claims } = await signRuleRequest(rule, { nonce, responseUri, iatUnix }, authorKey); // the door's request, signed
const opened = await openRuleRequest(request, nowUnix);          // the person's side: the door's key derived here, nothing fetched
const list = await checklist(rule, heldReceipts, { asOf, trustLists });   // the person's side, first
const packet = await buildPacket({ rule, request: opened.request, entries, iatUnix });  // on the person's yes
const check = await checkPacket({ rule, request: claims, vp_token: packet.vp_token, ctx: { trustLists }, asOf }); // against what it signed
const routed = await route(rule, check, { asOf });               // automatic-yes | not-yet | to-a-person
if (routed.route !== "to-a-person") decisionFromRoute(routed, rule, { decidedAt: asOf });
```

Specs: [`specs/rule.md`](../../specs/rule.md) · [`specs/decision.md`](../../specs/decision.md) · [`specs/feel-subset.md`](../../specs/feel-subset.md) · [`specs/attestation/README.md`](../../specs/attestation/README.md) (the record algebra; the decision is one of its six types) · [ADR-0021](../../docs/adr/0021-rule-and-decision.md).

**Changes.**

| Version | Date | Change |
|---|---|---|
| **0.3.0-alpha.17** | 2027-01-02 | **Plain Node loads it (RW-46).** The built files named each other `./x`, which Bun and a bundler read and Node does not (`ERR_MODULE_NOT_FOUND`); they now say `./x.js`. Of the open packages' 141 exports 18 loaded in plain Node, none of them here. A check packs every open package and loads each export in Node ([`scripts/check-node.ts`](../../scripts/check-node.ts)). Takes `@kashscript/attest` `0.3.0-alpha.16` (from `0.3.0-alpha.14`), `@kashscript/identity-core` `0.5.0-alpha.2` and `@kashscript/lexicons` `0.10.0-alpha.1`. No source changed but the version: every rule, condition and decision is read as before. |
| **0.3.0-alpha.16** | 2026-12-26, and 2026-12-27 | **What attest reads as a checked acceptance, this package's readers now do too (KS-B2).** A receipt's countersigners may be named by `did:key`, and are given by their `did:kash`. A receipt that was withdrawn never counted; where something else is wrong with it too, its `problems` now say that it does not check. Of the status lists a check is given, each issuer's newest decides. **Where the runtime has no memory its own error is thrown,** and is no *not yet*. Where it lacks an algorithm, `readRule` and `readAdoption` throw identity-core's `ALG_UNAVAILABLE`: they said that the envelope does not read. Takes `@kashscript/attest` `0.3.0-alpha.14` (from `0.3.0-alpha.13`) and `@kashscript/identity-core` `0.5.0-alpha.1` (from `0.5.0-alpha.0`). No format, code or rule changed.<br>**What its fresh read left (KS-B3):**<br>• **How long a number may be** ([`specs/feel-subset.md`](../../specs/feel-subset.md) v1.1). A text in a claim is a number only where FEEL holds that number exactly: at most 34 significant digits, in at most 64 characters. A duration is the same. A longer one is no number, and `route` answers it as it answers any other text that is no number. A very long one made it throw. **A rule's own literal past that is refused** (`FEEL_OUTSIDE_SUBSET`), so a rule that holds one no longer validates.<br>• **Where this runtime lacks an algorithm,** `readDecision` throws `ALG_UNAVAILABLE`, where it answered `null`, as for a text that is no decision. `readReceipt` of an SD-JWT, and of a record with a witness beside it, throws it too, and so does `checkPacket`. They said that the receipt, or its witness, does not check. Catch it apart from the rest, and never as *no*. |
| **0.3.0-alpha.15** | 2026-12-24 | **A host's release may fold the conditions' messages (KS-B1; ADR-0043, point 4).** One that defines `KASH_DIAG` false gets the FEEL parser's, checker's and evaluator's messages empty; a rule's refusal keeps its code and path, and every verdict is the same. **A release that defines nothing meets no change:** no condition, code, format or signature moved. |
| **0.3.0-alpha.14** | 2026-12-24 | **Not published by itself: `0.3.0-alpha.15` carries it, so what follows is new to a caller of `0.3.0-alpha.13`.** One receipt counts once: a rule under which one receipt could count twice is refused (`COUNTS_COPIES`, `DISCLOSURE_GAP`), and a yes never rests on two receipts that may be one record. A receipt whose credential's `exp` is a fraction that has passed no longer counts, and a packet an earlier version made over an envelope with extra members no longer matches its binding. See [`specs/rule.md`](../../specs/rule.md), its versions v5.5 and v5.6. |

**Size** (browser, minified; `test/browser.test.ts` prints it): 300.5 KiB, 100.8 KiB gzipped, with attest's verification inside; `/feel` alone 39.2 KiB, 12.3 KiB gzipped.

**In a release.** Define `KASH_DIAG` as `false` in the build (`define: { KASH_DIAG: "false" }` in Bun or esbuild) for the smaller size: the package's own code, every export, minified and gzipped, is then 55,258 bytes in `0.3.0-alpha.16`. A build that does not define it behaves as before, and carries 56,396 bytes.

**Depends on** `@kashscript/attest`, `@kashscript/identity-core` and `@kashscript/lexicons` only. In this repository `main` points at the TypeScript sources. The published package's is its built `dist/`, which plain Node loads from `0.3.0-alpha.17` on.
