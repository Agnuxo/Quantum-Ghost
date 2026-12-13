# Which performance gains preserve a separate decision for every page?

**QGF2.1 / QGF2.2 · 13 December 2026 · Research only**

Francisco Angulo de Lafuente · [ORCID](https://orcid.org/0009-0001-1634-7063) · [MIT](LICENSE)

[Contract](CONTRACT.md) · [Study plan](PLAN.md) · [Reproduction](README.md) · [Initial evidence](evidence/initial) · [Clean replay](evidence/clean)

The selected-pair protocol reduced direct application traffic by **19.82% per release**. On the clean host environment its median local release time fell **9.65%**. Each new strict page still requires a fully authorized release. A separate file experiment transferred 100 MiB with around 1.22% serialized overhead when counting each control record once. That result requires granting the whole file at once. It cannot provide an independent veto over subsequent pages.

## What changes in each experiment

| Configuration | Protection retained | Change that matters |
|---|---|---|
| QGF2.1 strict with original QGF2 | One consent and four role-specific dual signatures under the resulting permit on every 1–4,092 byte page, seven fresh links, three witness deposits, separate object exchange, one-use permits and ordered stream | Checks source pages against the approved file and keeps temporary uncommitted pages encrypted. The original wire cost remains. |
| QGF2.2 strict with selected witnesses | Two endpoints and both selected witnesses sign. Every active link and the object still use ML-KEM-768, HQC-192 and X25519. Every signed decision requires ML-DSA-65 and SLH-DSA-SHA2-192f. | Five live links. The third witness is absent from preparation. The signed pair and the authority choosing it become explicit trust decisions. |
| Atomic file, explicit experiment | The same release checks apply once to a file descriptor. Every ciphertext page has its own derived key, index and authentication tag. | A file secret can expose the entire file. After release the remaining pages cannot be revoked separately. The default strict path never selects this mode. |

The five links cover A–B and both links from each endpoint to the selected pair. No dummy acknowledgment replaces the omitted witness. An application requiring evidence from all three witnesses at preparation must stay with the original engine. No test establishes general security equivalence.

## Controlled observations

The [initial run](evidence/initial/measure.json) and the [clean run](evidence/clean/measure.json) used 12 matched blocks each. Every block ran one original and one selected transaction in alternating order. Sizes 1, 1,063 and 4,092 bytes and physical pairs 12, 13 and 23 each occurred four times. Each profile had one excluded warm-up. Every operation used fresh keys and a new process. No sample was discarded. These are measurements on one Windows x86-64 host with synthetic authorization. They include no WAN, TLS, interactive approval or physical hardware-token delay.

| Local time, median ms | Initial QGF2 | Initial QG22 | Clean QGF2 | Clean QG22 |
|---|---:|---:|---:|---:|
| Handshake interval | 504.2 | 392.2 | 473.4 | 393.6 |
| Prepare through verified release | 915.9 | 790.1 | 879.2 | 794.3 |
| With operation provisioning and final accounting | 1,639.2 | 1,346.1 | 1,549.8 | 1,310.7 |

OpenSSL 3.5.8 performed SLH signing. The [driver](tests/measure.py) starts the full clock after creating lab authorities and databases, immediately before role provisioning. The inner clock starts at prepare and ends after the recipient releases the object. Full time includes signed enrollment, material generation, assertions and accounting. It excludes process startup and the optional durable retry coordinator. The clean release ratio was 1.101 with a descriptive 95% resampling interval of 1.082–1.135. This is exp(median(log(original / selected))) across blocks, with 10,000 resamples and seed 24311. It differs from the ratio of marginal medians. These intervals describe this workload only.

| Per release, serialized bytes | QGF2 | QG22 |
|---|---:|---:|
| All generated frames plus each publication once | 529,453 | 456,307 |
| Forwarded frames plus one injection per publication | 528,877 | 456,307 |
| Forwarded frames plus a copy per consumer | 958,816 | 768,751 |
| One signed enrollment plus one signed permit | 98,147 | 94,181 |
| Direct copies plus one copy of both control records | 1,056,963 | 862,932 |

The accounting uses actual frame and attachment lengths. It excludes distribution fan-out for enrollment and permits, retrieval requests, packet overhead, storage traffic and retry costs. Real control-plane traffic can exceed the last row. These values describe application content, not measured network throughput.

## Strict transfer and the separate whole-file hypothesis

The 1 MiB strict control used 257 consecutive QGF2 objects with a separate simulated consent for each. We measured **246,415,712 direct bytes** plus 25,223,779 bytes for one copy of each enrollment and permit. The initial run took 619.13 seconds with other tests active. It preceded the encrypted local scratch and source-index changes. The [clean strict run](evidence/clean/strict.json) took **452.82 seconds** on the final implementation, with 1,131,038 bytes of peak traced Python allocations. These two observations have different code and host load. The one full-length trial per implementation does not support a latency confidence interval.

A [supplemental strict QG22 test](evidence/postreview/strict_selected.json) used the same deterministic 1 MiB source with physical pair 13 and no third witness. It recorded 257 simulated consent calls, **403.87 seconds** and 1,015,617 bytes of peak Python allocations. Direct traffic was 197,569,007 bytes plus 24,204,517 bytes of one-copy controls. The total including these controls is 221,773,524 bytes, compared with 271,639,491 for the clean original control. Additional checks ran concurrently during part of the selected trial. These single full-file times are illustrative. Use the paired series above for timing comparisons.

| Atomic object | Clean QGF2 median s | Clean QG22 median s | QG22 direct bytes | Plus one enrollment and permit |
|---|---:|---:|---:|---:|
| 1 MiB | 1.832 | 1.501 | 1,824,551 | 1,918,732 |
| 10 MiB | 2.416 | 2.227 | 11,297,599 | 11,391,780 |
| 100 MiB | 6.579 | 5.643 | 106,040,403 | 106,134,584 |

There were three local transfers per size and engine per run, 36 transfers in total. Each hash was compared with the deterministic source. The 100 MiB selected range in the clean run was 5.548–5.782 seconds. The initial range was 6.144–12.678 seconds. The file clock includes sealing, operation provisioning, release, disk operations and verified restoration, excluding input generation, initial authority creation and the subsequent independent output hash. Peak traced Python allocations for the three selected 100 MiB clean samples were at most 622,460 bytes. This excludes native allocations, filesystem cache, subprocesses and disk storage. The file driver records the scheduled pair in its pair field. QG22 uses that pair. The original engine draws its own file pair, so this field is not an observation of which original witnesses acted.

The large-file results test the authorization-unit change. They cannot be counted as a speedup for an equally revocable strict file. There was no full 100 MiB strict run. After an interruption only the encrypted file copy can resume against a trusted pinned source. A strict authorization chain restarts.

## Faults and controls

The [rechecked baseline](evidence/postreview/availability2.json) always enrolls five roles. It then aborts the specified witnesses before or after preparation. In the [rechecked selected profile](evidence/postreview/availability22.json), a missing witness can be excluded before journal creation and enrollment. In its late-absence row the extra witness has no transaction role. We remove its idle journal and availability entry after preparation. That row is a nonparticipation control. The older QG22 late-absence rows in the initial and clean archives repeat the live case. No trial involved disconnecting a real machine. The [supplemental control](tests/late.py) checks both selected slots for each pair in row four, before any replacement. Each successful page invoked the synthetic consent callback once and collected four separately signed roles. The historical field consent_count records signers.

| Condition | QGF2 deliveries | QG22 deliveries |
|---|---:|---:|
| All live | 3/3 | 3/3 |
| Third member aborted before prepare (QGF2) or absent from startup (QG22) | 0/3 | 3/3 |
| After preparation, abort third role (QGF2) or detach unused journal (QG22) | 3/3 | 3/3 |
| Either selected member lost after preparation | 0/6 | 0/6 |
| One active witness, all three identities crossed with all three pairs | 0/9 | 0/9 |

The original one-witness rows covered only two distinct survivors. The final row uses the expanded [QGF2](evidence/postreview/sole_performance.json) and [QG22](evidence/postreview/sole_selected.json) matrices. In QGF2 the other two roles were aborted after enrollment and preparation failed. In QG22 only one witness journal existed and enrollment failed. None of the 18 cases reached consent. The fixed [intent example](tests/single.py) also checks the bytes inside the signed QG22 enrollment.

- The [coordinator tests](tests/dispatch.py) replace each of three pairs at three stages, including after the first grant. All nine completed with new enrollment, consent, lease and decision data. Two distinct injected faults occurred after both grants but before decryption, and after verified decryption but before the final ledger acknowledgment. The latter test recorded one successful opening. After reopening the ledger, all three choices of pair were refused without further consent. This tests a local fault and a reopened database, with no simulation of network consensus. Two simultaneous reservations had one winner, as did two competing fence transitions. An active reservation does not auto-expire into another authorization.
- A [restart regression](tests/restart.py) revealed that the local scheduler could redraw an aborted pair after the process reopened the ledger. Under a forced worst-case draw the [old scheduler](evidence/postreview/before.json) completed 0/3 retries. The [corrected scheduler](evidence/postreview/restart.json) excluded the last aborted pairing before drawing and completed 3/3 with a different pair and a new authorization. The transactional lease check remains mandatory. This deterministic control does not estimate a failure probability.
- The [wire tests](selected/exercise.py) recover 21 objects across seven language allocations and three sizes, including 15 mixed-language successes. Python and JavaScript reject the same 105 cases each at the expected stage. The JS wire adapter receives a trusted transaction context. The Python host implements enrollment and persistent policy. JavaScript and Python share the HQC provider.
- [File tests](tests/files_check.py) cover seven positive lengths, 25 distinct malformed inputs, interrupted ciphertext copy and prefix corruption, a modified source, refusal after the first page, and concurrent no-replace publication. The [mutation trace](evidence/postreview/files.json) records callback index 0 only. A changed second page never reached its approval callback. The independent JS page implementation is intentionally limited to small public vectors.
- [Controls](selected/controls.py) cover 49 denials, a 9,201-byte strict transfer with the selected engine, 16 per-bit coalitions of the four active slots and 16 family disclosure subsets. In the simulated disclosure model two subsets recover the test object and four produce a dual signature. Undisclosed exchange inputs are replaced with zeros and the test supplies internal fields. This experiment tests injection of disclosed inputs. It cannot establish resistance to all cryptanalytic advances.

### What the disclosure models reveal

In the subset table, L supplies ML-KEM outputs and the ML-DSA signing capability. H supplies HQC outputs, X supplies X25519 outputs and S supplies the SLH-DSA signing capability. The object and record controls succeed for L+H+X with or without S. The signature control succeeds for L+S with or without H and X. The controls assume the underlying hashes, HKDF, randomness, implementations and authentication tags work. S models loss of a signing capability only. The test does not model a global failure of hash functions or an active adversary with full control of a compromised host.

The 16 per-bit coalitions are deliberately limited to U for A, V for B and the two unwrapped witness contributions for slots 1 and 2. Only the full collection determines G in this restricted algebraic model. Real endpoints see more. A [separate trace](evidence/postreview/views.json) records only event order. A derives the object key using G during offer, before the simulated decision. B uses G during release. A sender retaining its inputs or plaintext falls outside the share-only result. A compromised recipient can retain everything it receives.

## Symbolic scope

[ProVerif model](formal/release.pv) · [Mutation driver](formal/symbolic.py)

For one abstract release, five queries held. Acceptance required consent and both matching grants. The opening event required the committed ciphertext. An external observer did not obtain the file. Completion was reachable. Removing the permit or second grant check, accepting a first grant for the wrong context, omitting the ciphertext check or exposing the key produced the predicted counterexamples. The model assumes a pinned context and ideal signatures, hashing and encryption. It abstracts the entire file into one ciphertext. It does not derive key secrecy from the real KEMs or prove the coordinator, the seven- or five-channel composition, crash behavior or code.

## Evidence boundary

The study is internal and the plan was recorded locally. The supplemental two-slot and lost-confirmation tests were added after review and use the final sources in both environments. The initial timing series preceded additional checks tying the physical journal to the signed seat. The clean replay uses the final mapping checks and encrypted strict scratch. The [post-review checks](evidence/postreview) cover the subsequent scheduler correction, membership logging, mutation callback and sender boundary. The scheduled performance trials bypass the optional coordinator. These checks do not change the recorded timings. The [reproduction guide](README.md) lists the checks and profile choices. Two software environments on the same host do not establish independent operators. Outstanding work includes trusted user consent, physical key custody, rollback-protected deployment, third-party review, side channels, fault-tolerant distributed coordination and independent HQC implementations. A sender can retain plaintext. A recipient can retain released material.
