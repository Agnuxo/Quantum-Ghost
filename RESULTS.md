# Experiments and measured boundaries

Francisco Angulo de Lafuente · 13 December 2026 · MIT · [Plan](PLAN.md) · [Threat model](SECURITY.md)

With one permit for 1 MiB, the first series took 3.9205 s and the clean replay 3.5111 s at the median. The clean median was 1,920,632.0 application bytes. Relative to the archived QGF4 run (862.03 s and 221,773,524 bytes), the descriptive reductions are 99.59% in time and 99.13% in bytes. These compare a single traced historical run with six current local observations. There is no network throughput claim.

## Size and latency

| Profile | Input, bytes | n | Median s | Range s | Median app bytes | Range bytes |
|---|---:|---:|---:|---|---:|---|
| QGF4 | 32 | 6 | 4.4062 | 3.6283–4.9289 | 862,932.0 | 862,932–862,932 |
| QGF4, recorded | 1,048,576 | 1 | 862.0290 | Single observation | 221,773,524 | Fixed |
| QGO1 first | 32 | 6 | 3.4496 | 2.6487–4.1608 | 868,046.5 | 867,959–868,134 |
| QGO1 first | 1,048,576 | 6 | 3.9205 | 3.2994–4.9716 | 1,920,632.0 | 1,920,631–1,920,633 |
| QGO1 clean | 32 | 6 | 3.8935 | 2.6494–4.2328 | 867,960.0 | 867,959–867,960 |
| QGO1 clean | 1,048,576 | 6 | 3.5111 | 2.6797–5.7924 | 1,920,632.0 | 1,920,631–1,920,804 |

The clean 32-byte case used 867,960.0 application bytes and took 3.8935 s at the median. The fixed ceremony dominates. The earlier 32-byte QGF4 control used 862,932 bytes. The new small case added 5,028.0 bytes, including one padded payload record, a header, two 32-byte return inputs and verification JSON. This is a poor bandwidth choice for a single small secret.

The [archived large-file baseline](history/Quantum-Ghost-QGF4/evidence/final/strict.json) used 257 independent permits, 1,028 signing roles, a disk destination and Python allocation tracing. The new path uses one permit, four signing roles and authenticated return in memory. All comparable runs recovered the same SHA-384 for the same source. The large-object design met the prespecified 95% byte and 90% time targets for this comparison. The protocol changes the unit of consent and the I/O path. The design does not isolate a causal speedup for an individual primitive, and the historical comparison supplies no reliable confidence interval for a speed ratio.

The [exact-size small control](evidence/baseline32.json) was added after the initial plan. From the historical QGF4 directory with the same Python environment, call the function trial in tests/measure.py with arguments "QGF4", 32 and each pair 12, 12, 13, 23, 12, 13, 23, discarding the first warmup. The unchanged historical profile publishes a local file and does not include WebAuthn. Results describe the study host under concurrent load. No superiority for small objects was hypothesized.

Both final series ran on the same Windows x86-64 PC under concurrent workloads and overlapped in time. Two warmups per series were excluded as planned. The replay used an isolated copy with empty dependency directories, fresh pinned Python packages, a separate npm cache, no previous source on the module path and the PowerShell commands in [README](README.md). Code, locks and the plan matched byte for byte. Browser, OS, OpenSSL and ProVerif were external prerequisites. Neither a second machine nor an independent research group participated.

### All final measured trials

| Series | Block | Physical pair | Source bytes | Seconds | WebAuthn JSON | App bytes |
|---|---:|---|---:|---:|---:|---:|
| first | 1 | 12 | 32 | 2.648704 | 812 | 867,960 |
| first | 1 | 12 | 1,048,576 | 4.891385 | 812 | 1,920,632 |
| first | 2 | 13 | 1,048,576 | 3.437470 | 812 | 1,920,632 |
| first | 2 | 13 | 32 | 2.933307 | 811 | 867,959 |
| first | 3 | 23 | 32 | 3.525062 | 984 | 868,132 |
| first | 3 | 23 | 1,048,576 | 3.299424 | 813 | 1,920,633 |
| first | 4 | 12 | 1,048,576 | 4.971552 | 811 | 1,920,631 |
| first | 4 | 12 | 32 | 3.374167 | 986 | 868,134 |
| first | 5 | 13 | 32 | 4.160760 | 986 | 868,134 |
| first | 5 | 13 | 1,048,576 | 3.837168 | 811 | 1,920,631 |
| first | 6 | 23 | 1,048,576 | 4.003812 | 812 | 1,920,632 |
| first | 6 | 23 | 32 | 3.980298 | 813 | 867,961 |
| clean | 1 | 12 | 32 | 3.337243 | 812 | 867,960 |
| clean | 1 | 12 | 1,048,576 | 3.329929 | 812 | 1,920,632 |
| clean | 2 | 13 | 1,048,576 | 5.792363 | 812 | 1,920,632 |
| clean | 2 | 13 | 32 | 3.647668 | 811 | 867,959 |
| clean | 3 | 23 | 32 | 4.139386 | 811 | 867,959 |
| clean | 3 | 23 | 1,048,576 | 4.091109 | 984 | 1,920,804 |
| clean | 4 | 12 | 1,048,576 | 3.692211 | 811 | 1,920,631 |
| clean | 4 | 12 | 32 | 4.157764 | 812 | 867,960 |
| clean | 5 | 13 | 32 | 4.232788 | 812 | 867,960 |
| clean | 5 | 13 | 1,048,576 | 3.031995 | 812 | 1,920,632 |
| clean | 6 | 23 | 1,048,576 | 2.679734 | 812 | 1,920,632 |
| clean | 6 | 23 | 32 | 2.649387 | 812 | 867,960 |

The timer starts just before the trusted host transfer call and ends on return, including hashing, object encryption, channel and role operations, WebAuthn assertion, local journals and recovery. It excludes fixture setup, registration, a real user, provisioning, retries, packet headers and wide-area network time. The byte estimate sums logical direct delivery, one copy of each control, the padded payload and two canonical JSON messages. Browser-generated assertion encodings can vary. See [first](evidence/first/benchmark.json) and [clean](evidence/clean/benchmark.json).

## Replicated checks

| Question | Outcome in each completed final series | Evidence |
|---|---|---|
| Can different implementations exchange objects? | Four mixed 32-byte and 1 MiB deliveries, both directions, plus a shared deterministic two-chunk vector | [Objects](evidence/clean/objects.json) |
| Are wire errors rejected at the intended step? | 21 recoveries, 210 expected denials including each omitted vote, malformed handshakes, replay, altered attachments, cutoffs and interruption | [Interoperability](evidence/clean/interop.json) |
| Does any tested single-family disclosure recover the message? | No. Sixteen combinations, 16 retained-factor subsets and 49 journal, roster or approval controls. A copied primary produced a valid primary signature. | [Controls](evidence/clean/controls.json) |
| What changes after copying the client? | A different credential and absent UV failed. With access to the same authenticator, either first submitter won. A restored verifier permitted replay. | [Fork](evidence/clean/adverse.json) |
| Are contributions checked? | Two distinct ticket keys, input mutation controls for each slot, wrong peer key denied, both secrets required on the ordinary path | [Ticket test](protocol/adverse.py) |
| What survives interruption? | Four forced exits per series, eight files checked per exit. Only child database files were present, with no synthetic plaintext marker. Each fixture was removed. | [Faults](evidence/clean/adverse.json) |
| What does timing enforcement cover? | Five invalid initial samples, subsequent wall and monotonic regression, a frozen wall with a 42 s monotonic advance and a silent authenticator were refused. The lock and pending challenge were cleared. | [Controls](evidence/first/adverse.json) |

The two branch-order controls copied the complete pending client request as canonical JSON and used separate client objects against one server state. One control used a second browser and a different credential at the same RP. The separate credential made its own signed assertion over the same challenge, which the pinned verifier rejected. The ordering controls used permission to invoke the same enrolled virtual device. A separate test cloned the verifier's pending state and reused the completed response. The experiment did not clone a physical token, entire machine, trusted issuer or user. A copied output remained available. The [full procedure](protocol/adverse.py) includes the controls.

## Symbolic analysis

[ProVerif 2.05 source](protocol/release.pv) · [Results and counterexamples](evidence/clean/proof.json) · [Mutation driver](protocol/symbolic.py)

Nine properties held. An acceptance required a verified permit, A and B votes, both witness votes and two reservation events. Opening required a matching sealed object. The attacker did not learn the symbolic file. The negative reachability query was false, so completion was possible. Nine deliberately weakened variants falsified the corresponding properties. The controls remove or misbind a check, omit the file commitment or disclose the master.

One symbolic object and an unrelated past context are modeled. Dual verification becomes an ideal signature. Trusted journal facts, a permit after device verification, endpoint factors and secret return channels are axioms. The model treats a chunk as ideal authenticated encryption, abstracts each KEM tuple, and represents both fresh return inputs. Its central process constructs and consumes the correct grant boxes. It does not prove that a distributed implementation creates those exact boxes over adversarial transport. There is no model here for computational hardness, shared library flaws, grant races, SQLite, clocks, arbitrary objects, USB hardware or the full WebAuthn state machine. These abstractions avoid treating implementation-specific side effects as cryptographic deductions. See [security boundaries](SECURITY.md).

## Deviations and negative results

- The [pilot](evidence/superseded/pilot.json) wrapped each ticket key with a contribution found inside the decoded grant. This added no independent input beyond that grant for a party with the ticket and transcript. The final protocol adds a different 32-byte secret on each B-to-witness path. The low-level receiver returned a capsule. The final B interface authenticates all chunks before returning bytes to the host.
- With frozen wall time the pilot returned bytes after a 42 s monotonic advance. An endpoint exception also left the next challenge blocked. [Before](evidence/superseded/precheck.json) and [after](evidence/superseded/postcheck.json) record those interventions. Later review found that negative infinity at initialization was accepted and an entirely silent adapter still held the gate at 31 seconds. [Pre-fix observations](evidence/superseded/stall-before.json) and final adverse runs retain the evidence.
- The first crash harness shared a browser profile directory with the process under test. An open browser log blocked inspection. The final harness runs the virtual authenticator in a separate process and scans only the disposable protocol directory. The old harness result is inconclusive. The first installation attempt was superseded during review. A historical page-only test initially referenced the old strict transfer module. Its enrollment controls were retained and the obsolete transfer was replaced by the actual object tests.
- A synthetic 400 ms delay before worker startup extended a one-second queue budget to 1.406 s before the fix. The adapter was refused. Repeating the test with a fresh budget sample after startup gave 1.010 s and refusal. These are individual local observations. Four deterministic controls now check remaining time, regression, expiry and NaN after startup. [Previous run](evidence/superseded/pre-startup.json) and [previous replay](evidence/superseded/pre-startup-clean.json) are separate.
- Earlier [intermediate](evidence/superseded/intermediate.json) and [intermediate replay](evidence/superseded/intermediate-clean.json) timings are preserved separately. Interim and final timings were never pooled. Review was internal. These are experimental observations.
