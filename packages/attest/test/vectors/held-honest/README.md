# Honest bundles, pinned (KS-H1)

The six practice bundles the engine serves beside its sample engagement (Duedale's `apps/duedale-landing/public/practice/jobs`
and `…/chain`, copied byte for byte on 2026-12-04; the three under `jobs` are also Indorania's site samples, the same bytes).

Each `*.report.json` is the full report `verifyCountersignBundle` gave for its bundle **before** attest counted only keys
somebody is shown to hold (0.3.0-alpha.6, by `pin.ts`, run once). `../../held-honest.test.ts` holds every later verifier to
them, field for field: a rule about who counts may not change what an honest bundle reports.

`added.json` holds what a report says since 0.3.0-alpha.14 and those did not: every fault (`reasons`), and each
acceptance's place in the bundle (`index`). Written by hand (KS-B3), and held by the same test.

Practice records with practice keys. Nothing here is a real person's record.
