# What does one signature per group save?

**Quantum Ghost Live · QGF2 · 13 December 2026**

Francisco Angulo de Lafuente · [ORCID 0009-0001-1634-7063](https://orcid.org/0009-0001-1634-7063) · [MIT](../LICENSE)

The fastest QGF2 arm took **894 ms** per approved object at the median, down from **2,267 ms** in a matched local QGF1 run. Sending one copy of each attachment into a shared distribution system cut protocol bytes at that boundary by **44.7%**. Sending the same data separately to each recipient increased bytes by **0.32%**. The choice of transport determines whether the traffic saving exists.

[Plan](PLAN.md) · [Protocol](CONTRACT.md) · [Replication](README.md) · [Raw observations](results) · [Public vector](vectors.json)

![Four latency arms and two ways to count delivery](comparison.gif)

## Why a digest alone cannot solve the problem

QGF1 creates 23 signature-bearing frames. Fourteen carry distinct handshake signatures. The other nine carry four distinct approvals, distributed as four copies from A, three from B and two individual witness votes. Two generated frames for the unused witness stay local. Counting the 23 as repeated copies of one signature would erase authentication of different messages.

QGF2 groups the fourteen flight statements into six ordered vectors. Each contains only leaves for one signer in one flight of one operation. The recipient checks its own exact slot and both signatures over the group. A and B each encrypt one complete dual approval, then send its digest and opening key through authenticated confidential links. Witness approvals remain individual. This brings transport and approval signing from **18 to 10 dual signing operations**. Separate enrollment and operator signatures remain mandatory in the enrolled harness. Every consumer obtains the complete attachment and verifies it locally.

## Matched timing experiment

[Measurements](results/paired.json) · [Driver](benchmark.py) · [Audit](verify.py)

| Arm | Median ms | Observed range ms | With provisioning, median ms | Paired speed ratio, 95% resampling interval |
|---|---:|---:|---:|---:|
| QGF1, original provider | 2,266.6 | 2,203.8–2,379.2 | 2,825.9 | 1.00 |
| QGF2, same provider, serial | 1,473.2 | 1,444.0–1,548.2 | 2,103.1 | 1.54 (1.51–1.55) |
| QGF2, native SLH signing, serial | 1,131.6 | 1,119.6–1,260.7 | 1,746.8 | 2.00 (1.99–2.02) |
| QGF2, native SLH signing, four workers | 893.5 | 859.4–922.8 | 1,498.0 | 2.53 (2.49–2.62) |

The two median times fell by 60.6% and 47.0% respectively for release and release with provisioning. The serial comparison isolates the combined protocol changes. The next steps change the SLH signer, then the scheduler. No arm reduces the signature parameters, the number of fresh exchanges or the witness threshold. The [earlier study](../diversity/REPORT.md) reported 3,043 ms under other conditions. Only contemporary matched runs enter the speed ratios.

We recorded the [plan](PLAN.md) digest before timing. A pilot informed the plan. There was no external preregistration. Twelve matched blocks vary payload (1, 1,063 or 4,092 bytes) and witness pair (12, 13 or 23). Each level occurs four times. Each block runs all four arms in fresh Python processes with balanced order. We retained all 48 samples and recorded four excluded warm-ups. Each operation has new keys and randomness. Timing uses a monotonic clock from just before synthetic payload construction through verified release, including a synthetic local consent callback, operator permit, journal checks and cryptographic work. The longer interval adds role provisioning, enrollment and the post-release assertions, payload hashing and frame accounting inside deliver(). Both exclude interpreter startup, authority creation, initial database setup, human delay and real transport. The local timing path passes attachment bytes in memory.

The machine ran Windows x86-64, Python 3.13.7, cryptography 51.0.1 and pqcrypto 1.0.0. Native signing used OpenSSL 3.5.8. The scheduler uses up to four threads. For each arm the ratio is exp(median(log(paired baseline time / arm time))). The interval uses the 2.5th and 97.5th percentiles of 10,000 resampled blocks with replacement, seed 7413. These descriptive intervals reflect variation within this host and schedule. They omit host selection, thermal drift, network delay and operational variation.

**Replication.** A [second complete run](replication/paired.json) on the same host recorded medians of 2,320.9, 1,492.0, 1,149.8 and 877.9 ms in the same arm order. Both runs passed the same functional checks. We report the first series as planned and keep the repeat separate. [Tool identity](environment.json) records the local ProVerif executable used for these tests.

## Byte accounting per successful operation

| Accounting boundary | QGF1 bytes | QGF2 bytes | Change |
|---|---:|---:|---:|
| All 49 generated frames and each distinct attachment once | 1,034,142 | 529,453 | −48.80% |
| 47 routed frames and one publication per attachment | 955,780 | 528,877 | −44.67% |
| 47 routed frames and one copy per consuming peer | 955,780 | 958,816 | +0.32% |

QGF2 routes 216,365 bytes directly. Its eight attachments total 312,512 bytes. In the [storage experiment](results/transport.json), five local reader processes made 19 reads totaling 742,451 bytes for each of three witness selections. The host still performs the cryptographic checks. A remote publisher plus a remote store serving separate downloads would move **1,271,328** application bytes across those combined legs. The single-publication count applies at the producer boundary or on a medium with genuine one-to-many transmission. Every peer still needs the data. A file store does not guarantee a network saving.

All rows count serialized protocol content and exclude enrollment (59,060 bytes), permit (39,087 bytes), requests to the store, framing, transport security overhead, retries, packet headers and local service calls. The [historical QGC1 observations](../diversity/results/bench.json) count 134,840 generated bytes and 121,116 routed bytes under a different suite. No downgrade enters this comparison.

**For point-to-point links**, the [QGF1 compatibility runner](compatible.py) retains the original protocol and changes only the signing provider and execution schedule. A [separate series](results/compatible.json) measured 1,318.5 ms median over twelve releases after one warm-up, with the original 955,780 routed bytes. All thirteen replay controls rejected. This series was outside the paired design.

## Checks and falsification

| Evidence | Observed outcome |
|---|---|
| [Mixed Python and JavaScript](results/interop.json) | 15 mixed-language deliveries and six single-language controls recovered all 21 objects exactly across seven role allocations and three witness pairs. Both stacks rejected the same 110 cases each at the expected stage, including 16 new attachment cases and two version downgrade checks per stack. |
| [Peer](results/peer.json) and [boundary](results/boundaries.json) checks | 30 omitted or altered inner approvals under fresh outer protection, plus 32 boundary checks. |
| [Policy and disclosure controls](results/controls.json) | 53 denials, a reassembled 9,201-byte stream, 16 family subsets and 32 custodian coalitions. The fixture supplied intermediate plaintext fields and substituted zero bytes for undisclosed exchange inputs. The full exchange disclosure recovered the test object. A single disclosed exchange family did not. Both signature families together could sign a chosen message. |
| [Prior regressions](results/regression.txt) | 17 blocked cases and two successes after disconnecting an unused witness following preparation. |
| [ProVerif 2.05](results/proof.json) | Three properties held, completion was reachable and four weakened models produced counterexamples. |

The [additional model](references.pv) covers a representative two-leaf vector with the primary signing key disclosed, an adversarial public store and a confidential authenticated reference link. It checks injective agreement on the accepted leaf, correspondence of the fetched ciphertext to the transmitted one before opening it, and vote secrecy. The [controls](symbolic.py) separately remove the counter-signature check, leaf binding or ciphertext identification, or reveal the encryption key. The model assumes ideal cryptography and a single exchange. The seven earlier QGF1 properties cover their original abstractions. The earlier literal composition exhausted its 600-second budget. No whole-system computational or implementation proof follows.

## Decision and limits

Use QGF2 for experiments with shared publication and explicit support at every endpoint. Keep the compatible runner for experiments requiring original wire formats or low aggregate unicast bytes. Do not retry an invalid QGF2 operation with QGF1.

The signed group links flights and can delay several channels if any required input or attachment is unavailable. Observers may correlate references, timing and store access. The native interface, local library selection and concurrency add failure modes. Both language paths share the HQC implementation. [NIST selected HQC for standardization](https://csrc.nist.gov/pubs/ir/8545/final). This experimental build claims no FIPS validation. Software keys, trusted endpoint behavior, shared symmetric and hash primitives, isolated custody, rollback resistance and the operator's policy remain assumptions. A live compromised endpoint can retain plaintext. These measurements establish specific performance results and exercised rejection behavior. They cannot establish zero loss of security.
