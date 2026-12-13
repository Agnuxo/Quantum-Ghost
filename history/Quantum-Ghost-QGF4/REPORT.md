# QGF4 | Can two file records constrain repeated release?

Francisco Angulo de Lafuente · 13 December 2026 · MIT · Internal synthetic study  
[Pre-test plan](PLAN.md) · [Storage plan](ADDITIONAL-PLAN.md) · [Review changes](AMENDMENT.md) · [Evidence map](EVIDENCE.md) · [Security limits](SECURITY.md) · [Credits](CREDITS.md)

**After a successful delivery, restoring either file record alone did not allow another delivery in the tested scenarios. Restoring both records allowed a second authorization and a second file.** The combined host changes incurred a latency cost in this experiment. The ratio of QGF4 to QG22 median latency was 2.06× in the first final series and 1.91× in the clean replay. The median of the paired differences was +1,793.48 ms and +1,679.76 ms respectively. The wire algorithms and successful one-attempt application byte counts were unchanged. No general security equivalence or industrial performance advantage is established.

## 1. Treatment and controls

The frozen QGF2.1 / QGF2.2 package is the reference. Its original strict path and optional retry coordinator were separate. For single-page comparisons both arms use physical witness pairs 12, 13 or 23 under QG22. The treatment adds the file claims, attempt lease, phased writes and serial witness dispatch with a fence before requesting the second grant. The experiment measures this bundle. It does not isolate the cost of any one write. The original seven-link QGF2 mode and QGF3 are outside this comparison.

![Request and approval sequence](figures/flow.png)

Each successfully published page has at most 4,092 bytes, a fresh triple object exchange and five fresh triple channel exchanges. One synthetic consent decision permits A, B and two selected witnesses to each sign with two families. These roles are simulated by one operator. Replacements cannot carry grants between attempts.

## 2. Controlled faults

| Final check | Observed outcome |
|---|---|
| Input and policy constraints | 23 intended refusals |
| Competing local claims | One winner among six threads |
| Single-record restoration after a success | No repeat with either record restored individually |
| Both file records restored | The same token produced a second output with a new consent |
| One-store control | A repeated claim succeeded after restoring its sole record. This control is a claim test. |
| Witness lost after the first grant | 6/6 replacements completed across both slots of each pair. Two consents and seven signed roles across the two attempts. |
| Denial, expiry, cancellation and staging cases | 20/20 expected outcomes. No new file published and a retry with the old token was blocked. Some cases opened a page before later refusal. |
| Process death after claim or after fencing | Four child processes exited at their assigned point across two journal configurations. Both records refused a repeat claim on reopen. |
| Earlier expiry defect | A synthetic wall clock reaching the deadline on fsync return allowed publication in the pilot. Corrected code refused it. |
| One-sided stop | A pre-claim stop can be erased if the sole stopped store is restored. A confirmed two-store cancellation blocked either single restore. |
| Cross-thread cancellation | The original connection could not perform the stop on a different thread. Dedicated connections revoked both records. |
| Permit clock regression | The intermediate host missed a one-second transient regression. All four targeted backward readings on the final host caused refusal. Monotonic time is assumed trustworthy. |
| Cleanup error after a successful link | An exception reached the caller with two committed rows and both names referring to the same plaintext. Retrying the token was blocked. |
| Abrupt process loss after sync | No final file. A private staging file still held the complete 23-byte synthetic plaintext. |

[Final controls](evidence/final/checks.json) · [Authority and role count](evidence/final/boundary.json) · [Administrative tests](evidence/final/late.json) · [Crash residue and clock](evidence/final/residual.json) · [Fresh-process results](evidence/final/storage.json) · [Scope](evidence/final/scope.json)

These tests use disposable local SQLite data. They show why at least one request store must retain the token and why staging and backups need independent protection. The cancellation action uses the stable token across owners. Never treat a partial cancellation as confirmation. The final time decision occurs immediately before link dispatch. It cannot control the scheduler or OS completion time.

![Repeated delivery after a snapshot restore](figures/restore.png)

## 3. Timing and cost

Each row below is a separate 12-block AB/BA comparison with two additional excluded warmups. The interval describes within-block median differences resampled 10,000 times (seed 4422). Positive values indicate more time for QGF4. The three host revisions are mapped to their digests in [the amendment](AMENDMENT.md). No row pools revisions.

| Generation | QG22 median ms | QGF4 median ms | Paired difference ms | Descriptive 95% interval, ms |
|---|---:|---:|---:|---:|
| Pilot | 1,514.72 | 3,066.40 | +1,545.22 | +1,030.13 to +1,703.31 |
| Pilot replay | 1,868.87 | 4,154.47 | +2,192.70 | +1,873.16 to +2,437.52 |
| Intermediate | 1,910.31 | 3,642.77 | +1,861.31 | +1,722.89 to +1,961.04 |
| Intermediate replay | 2,104.34 | 4,760.77 | +2,616.47 | +2,412.86 to +2,901.02 |
| Final host | 1,652.86 | 3,410.38 | +1,793.48 | +1,564.87 to +1,861.18 |
| Final replay | 1,826.62 | 3,480.39 | +1,679.76 | +1,297.37 to +1,929.64 |

The first final QGF4 range was 3,063.40–3,821.03 ms against 1,433.36–1,940.41 ms. In the clean replay QGF4 ranged from 2,992.63 to 7,337.36 ms and QG22 from 1,492.40 to 2,892.30 ms. The raw samples are available for the [first final series](evidence/final/timing.json) and the [clean replay](evidence/final-replay/timing.json). Tests used local CPU and disk with concurrent workloads. These results do not predict network latency. The final replay ran in a separate clean source tree under the same interpreter. Both final series overlapped other work on the same host. Timing differences between series include this uncontrolled contention. An earlier [journal experiment](evidence/pilot/storage.json) measured 5,226.25 ms by default and 5,370.60 ms with TRUNCATE/EXTRA. Its paired interval of -362.34 to +730.39 ms crosses zero. The candidate is disabled by default.

| One full MiB | Seconds | Peak traced Python bytes | Consent decisions | Signed roles |
|---|---:|---:|---:|---:|
| Pilot | 1,041.39 | 964,242 | 257 | 1,028 |
| Intermediate | 1,044.19 | 964,178 | 257 | 1,028 |
| Final host | 862.03 | 961,224 | 257 | 1,028 |

All three files matched the SHA-384 digest of the deterministic source. The [final run](evidence/final/strict.json) is a single traced transfer. Peak Python allocation excludes native code, system caches and I/O buffers outside Python. Each full transfer took 257 attempts, 1,028 role approvals, 197,569,007 direct application bytes and 24,204,517 bytes of one-copy control records. Together these total 221,773,524 bytes. The one-attempt per-page counts are 768,751 direct bytes, 456,307 bytes counting each publication once, and 94,181 bytes of controls. In the six simulated single replacements the two attempts together budgeted 1,498,354 direct bytes and used 188,362 control bytes per completed page. In the abandoned attempt three of five assigned encrypted approval attachments were resolved. The unicast budget includes both unused allocations (78,002 bytes). Two successive replacements used three sets of controls, totaling 282,543 bytes. These figures model application distribution. No network transfer was measured. See the [instrumented counts](evidence/final/accounting.json).

The large-file path deliberately keeps each veto. These measurements make it unsuitable for routine bulk traffic in its present form. A small synthetic recovery secret is a more plausible test case. There is no real customer trial or comparison with a competing product.

## 4. Formal and implementation boundaries

The [ProVerif model](formal/release.pv) checks one abstract release with a prior context. Seven queries held, completion was reachable and seven weakened variants produced the expected counterexamples. Two private constructors represent trusted state observations. They are ideal facts. They do not model SQLite, a real signature command, crashes, timing or the actual KEM composition. The [finite state checker](formal/state.py) visits 248 states summed across 12 configurations with two invocations, a single token and at most one reset per store. Dual claims preclude a second opening in this abstraction with at most one store reset. A sequential reset of both permits a counterexample. A one-store weakening fails when its sole record is reset.

Python and Node agree on the separate public host vector. The unchanged QG22 [wire checks](evidence/inherited/interop.json) recovered 21 objects and observed 210 expected rejections. Both language paths share the Python HQC provider. Only Python implements the full QGF4 host. A [verifier sensitivity test](tests/evidence_guards.py) changes twelve saved fields in disposable copies, one at a time, and requires rejection at the corresponding check. This tests the assertions in the analysis code. A release signed by a trusted key would still be needed to authenticate its origin. No independent audit, real key custody, endpoint compromise recovery, physical erasure, power interruption test or distributed consensus is claimed. This work preserves the underlying authorship and ships no native crypto provider.
