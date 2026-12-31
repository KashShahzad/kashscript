/**
 * A preload: a child process whose WebCrypto reads no key of the algorithm that `WITHOUT` names, from its start to its
 * end (KS-B3). `bun --preload ./test/helpers/without.ts <file>`.
 */

import { lacking, type Lacking } from "./no-algorithm";

void lacking(process.env.WITHOUT as Lacking, () => new Promise<never>(() => {}));
