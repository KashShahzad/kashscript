# Indorania's host standards (practice)

Eight open rulebooks: the standards a host meets to list at a door of Indusland's app. Indorania writes and signs them. Any organisation may adopt one for its own door, with its own values inside the bounds the rule sets, or fork it.

**They are practice.** Each condition names who answers for it: the host's own word, guests who accepted the host's receipts, an authority's licence, an independent assessor or an insurer. The bodies named as issuers are practice ones. Until a real body issues signed records, a host brings paper, and a person reads it.

| Rulebook | For | Door | Version | Hash |
|---|---|---|---|---|
| [host-eat](host-eat/v2/rule.md) | A place to eat | Nosh (eat) | 2 | `172ad86eac8e1df051fcdb2ad2815b1e1e429bd613a2c94eb9fef95e2d92eee5` |
| [host-guide](host-guide/v1/rule.md) | Guides | Kumak (guides) | 1 | `7820f0b73a64657bd80aa7744411e46563c2847d68df4472d69b89f56fb4b598` |
| [host-learn](host-learn/v2/rule.md) | Reading, learning and making | Maktub | 2 | `45effb043a13382b45734dd06c9b72b384c1e666969684c9265096868f92df95` |
| [host-ride](host-ride/v1/rule.md) | Rides and transfers | Karwan | 1 | `6ca66366d4c2d61a16374f2f3bbf422ed66e8d6c1637ab559513218e1ab78f03` |
| [host-shop](host-shop/v2/rule.md) | Shops and makers | Safeer | 2 | `ed4a362b15aca36362a215956c954dcd3ea90a10102bdb1ef16822adb74e3a1d` |
| [host-show](host-show/v2/rule.md) | Shows and events | Suroor | 2 | `062e8d4a3f6f6223ed2b67711ba1ebf5ece02b7f65b39bbdc8ed116d8f33351f` |
| [host-stay](host-stay/v2/rule.md) | A place to stay | Sabaat (stay) | 2 | `f397101c830d70b3d194201be1f3a3bb95fc7894c4296d3008e7f1647cd898ac` |
| [host-wellness](host-wellness/v2/rule.md) | Wellness and rest | Rahmat (wellness only) | 2 | `59fa7e0f47e1291a6bdca0bf606f0d273f79b775663a3c8422642fbbf62894a9` |

**In the standards about a place, a person says yes.** A machine only says what is missing. The host says in words what each place is, and a person at the listing desk reads every complete answer. In version 1 a machine said yes.

Earlier versions, which an adoption made under one still names:

| Rulebook | Version | Hash |
|---|---|---|
| [host-eat](host-eat/v1/rule.md) | 1 | `0346f730f21f86f4fa9d4c8409289e0242b6e838125bbede89010165e5694d8e` |
| [host-learn](host-learn/v1/rule.md) | 1 | `2ad1226ad70da3efcd7af17d8133d08ffcbfcf99b83826da8cf44ffbb472b5b3` |
| [host-shop](host-shop/v1/rule.md) | 1 | `7bcd428b1859b94e2c32e314056f85930fa4c5993dce596776218bd17c93c36b` |
| [host-show](host-show/v1/rule.md) | 1 | `b557d744b33b8c981e132791d02f1188cc66a04af9e51a8218f286bfcaca0969` |
| [host-stay](host-stay/v1/rule.md) | 1 | `071edcde73660ad881adc4a163c85729fdfac9553c59bbb0ae038a88789644ea` |
| [host-wellness](host-wellness/v1/rule.md) | 1 | `6e5e9ed3bb4d10fd514f5d0f55d38b5405026e94a82077e7ebb40745ecd7a50e` |

Each version has its own folder, with three files:
- `rule.json`: the rule;
- `rule.dsse.json`: its signed copy;
- `rule.md`: the rule in plain words.

**Who signs them.** Indorania's publisher key, `did:kash:6T5NWstArnUdecNHVUvGkjFCaomWi6CNr9TB1WACkNdN`. To check a signed copy offline, read it with `readRule` from `@kashscript/predicate`. It takes the key from the author's identifier, checks the signature and the rule, and returns the hash, which must equal the one above.

**Adopting one.** An adoption record (`kash.adoption@1.0.0`) names the rule by its id, version and hash. It sets only the values the rule leaves open, inside their bounds.

**Changes.** A change is a new version, in a new folder beside the old one. A published version never changes.

**Not here:**
- Indorania's note on what the law asks each kind of host, by province, which is published when a lawyer has read it;
- the practice issuers' keys, which never leave Indorania.

**Licence.** CC BY 4.0. Credit it as *Indorania's host standards (practice)*.
