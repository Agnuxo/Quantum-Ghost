# Which failures disclose a message?

**Quantum Ghost Live · QGF1 · 13 December 2026**
Francisco Angulo de Lafuente · [ORCID](https://orcid.org/0009-0001-1634-7063) · [MIT](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/LICENSE)

A single disclosed exchange family yielded at most one of U, V and C in a synthetic experiment. With all three exchange families disclosed, the same test recovered an actual channel record and object. Compromising both signature families made it possible to authenticate a fresh choice of message. These are different failure modes.

[Wire specification](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/CONTRACT.md) · [Reproduce](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/README.md) · [Known answers](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/vectors.json) · [Evidence](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results)

## Question and prediction

Francisco's design separates indispensable material across families. We test it with a fixed set of algorithms on every fragment. Alternating plaintext slices among algorithms would disclose individual slices when one failed. Here, all three shares contribute to the key for every fragment.

The tested design uses a three-input exchange, dual authentication and the failure predictions below. This is a project experiment without third-party preregistration. The earlier QGC1 release is the traffic comparator. The data are generated locally, with no production users or production secrets.

| Disclosure | Prediction for recorded material | Active consequence |
|---|---|---|
| L, lattice exchange and signature | U can open | A primary signature can be made |
| H, HQC | V can open | Neither signature supplied |
| X, X25519 | Two X-protected witness contributions give C | Neither signature supplied |
| S, SLH-DSA | No contribution | A countersignature can be made |
| L + X or H + X | Missing one post-quantum input | A complete dual signature is still missing |
| L + H | Only X remains for passive secrecy | No post-quantum confidentiality margin |
| L + H + X, with or without S | Channel record and released object recovered | No need to forge approvals for this passive recovery |
| L + S, with or without H or X | Passive recovery still requires all three exchanges | Both signatures can be produced for an arbitrary decision |

For a quantum-capable observer we conservatively give away X from the start. In this model, losing either post-quantum KEM in addition still leaves one. An active attacker with both signing families can impersonate participants in new exchanges. Signing an arbitrary decision was tested directly. An end-to-end live impersonation was outside the experiment.

## Measurements

### Disclosure and collusion

[Controls](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/controls.py) captured an authorized operation in a disposable local lab. The observer got the complete inner envelopes, the two selected witness boxes, public transcript inputs and the designated families' real shared secrets. This deliberately bypasses the outer channels when testing shares. For signatures, possession of the selected signing keys models perfect forgery. Unavailable signing keys were replaced with unrelated valid keys. The signature experiment uses a separate test identity and a fresh approval message.

All **16 subsets** matched the predicted outcomes in [controls.json](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/controls.json). Two subsets allowed passive recovery and four permitted a valid signature pair. Every proper subset of the exchanges failed the recorded channel and object checks. The extra object check even disclosed G and substituted a zero string for each unavailable exchange input. A zero substitution tests that one wrong input fails. It cannot rule out every possible recovery algorithm. The matrix models mathematical disclosure, without arbitrary code execution inside a provider.

For each bit we enumerated all 64 choices of U, V, C and the three witness masks. We grouped the observations of each of the 32 custodian subsets. In 28 subsets, every observable value had identical counts for G = 0 and G = 1. The four reconstructing subsets contained A, B and at least two witnesses. Independent uniform draws make the bit argument apply to the 256-bit construction. This is exact for **raw shares**. A sender sees all inputs during preparation, and an authorized receiver gets the result. Those endpoint states are excluded from the share argument. A recipient colluding with a sender who releases plaintext can always obtain it.

### Interoperability, lifecycle and streams

| Experiment | Observation | Record |
|---|---|---|
| Seven Python and JavaScript role assignments × three witness pairs | 21/21 approved objects matched, including mixed implementations | [Trials](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/interop.json) |
| Replay, omission, tampering, altered roles, abort, expiry, policy and boundary cases | 184/184 refused at the expected stage across the two stacks | [Checks](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/exercise.py) |
| Invalid inner approvals inside freshly authenticated outer records | 30/30 refused, covering five roles, three changes and both peer implementations | [Peer results](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/peers.json) |
| Missing inputs, cancellation, wrong selection and invalid padding | 17 refusals and two successful operations with an unused witness offline after deposit | [Regression log](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/regression.txt) |
| Wrong versions, pin aliasing, invalid shares, concurrent entry, clock and state errors | 32 refusals | [Boundary cases](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/boundaries.json) |
| Signed enrollment, permit, reuse, retirement, replay and stream state | 53 refusals including a copied primary without a permit, 20 reused component keys and retirement after both grants | [Lifecycle tests](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/controls.json) |
| Automatic object splitting | 9,201 bytes recovered as 4,092 + 4,092 + 1,017 with fresh exchanges and approvals | [Stream](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/enrolled.py) |

The JavaScript implementation uses Noble and WebCrypto. Python uses cryptography and pqcrypto. **Both use the same HQC provider** through a local process for JavaScript. The two wire implementations share test orchestration. Only the Python reference implements the new persistent enrollment, local custodian, permit and complete stream driver. The interoperability fixtures use pinned public keys, simulated policy and injected approvals. The older Go service, virtual authenticator, network and two-host exercises apply to QGC1 only. Its earlier evidence remains separately reproducible. The copied primary was able to sign. Two copied signing components can authenticate even without the intended custodian software.

## Traffic and latency

![Measured traffic contributions by algorithm](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/raw/v1.0.0-research.5/diversity/wire.gif)

The accounting boundary is the previous approved operation, from the first handshake to delivery. Each generated 49 frames. There were 47 forwarded frames because the unselected witness received neither approval packet. The [paired ledger](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/bench.json) includes frame lengths and forwarding flags for QGF1. For QGC1 it records only the byte totals. The [QGC1 delivery routine](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/recovery/lab.py) requires exactly 49 generated and 47 forwarded frames before reporting success. A distinct serialized enrollment including its signature takes 59,060 bytes. A permit and its signature take 39,087. The comparison excludes their distribution, other host calls, manifest coordination and transport framing. Latency includes permit generation and approval calls, excludes enrollment and process startup, and involves no external network.

| Profile | Generated bytes | Forwarded bytes | Median ms | Observed range ms |
|---|---:|---:|---:|---:|
| QGC1 | 134,840 | 121,116 | 32.481 | 27.674–38.963 |
| QGF1 | 1,034,142 | 955,780 | 3,043.327 | 2,877.296–3,571.408 |

Nine matched pairs used one Windows host, three sizes and all three witness pairs in a full grid. The order alternated, starting with QGC1. Input digests agreed. These descriptive times include different custody implementations and concurrent local work. They do not isolate an algorithm's causal effect. Repeating all exchanges for every fragment costs **7.67 times** the baseline bytes. At maximum payload, 4,092 bytes occupy about 0.396% of generated traffic.

| Component | Bytes per operation | Key generation ms | Encapsulate or sign ms | Decapsulate or verify ms |
|---|---:|---:|---:|---:|
| ML-KEM-768 | 18,176 | 0.240 | 0.053 | 0.080 |
| HQC-192 | 107,936 | 4.941 | 10.899 | 16.756 |
| X25519 | 512 | 0.080 | 0.086 | 0.032 |
| ML-DSA-65 | 76,107 | 0.188 | 0.326 | 0.112 |
| SLH-DSA-SHA2-192f | 820,272 | 4.102 | 130.089 | 6.650 |
| Other fields, shares, ciphertext and tags | 11,139 | — | — | — |

The component timings are medians of 21 separate single-primitive samples in Python. X25519 includes response key generation in its middle column. Signatures use 48-byte test messages. Eight exchanges and 23 transmitted copies of each signature explain the byte columns. There are 14 channel signatures and nine transmitted approval copies per family. Repeated copies explain why wire counts differ from signer invocations. SLH-DSA accounts for 79.3% of generated bytes. Repeating this profile for long files is expensive.

## Symbolic results

[ProVerif 2.05 disclosure model](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/disclosure.pv) gives the observer the wrapped contributions and ciphertext. [All 48 answers](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/disclosure.json) across 16 configurations agree with the synthetic trials. The symbolic terms require every argument. Each primitive is ideal. A surviving exchange result stays independent and secret. Signatures are unforgeable under undisclosed keys. Shared primitives, implementation errors and related-secret attacks lie outside this abstraction.

[Seven-channel composition](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/tuple.pv) verifies one symbolic release for pair 12. Seven queries cover injective channel agreement, all seven completions before release, four countersignatures, their authorization, prior consent and secrecy of the content and temporary witness keys. A separate reachability check finds release possible. Withholding consent prevents it. Each of five weakened versions produces a counterexample. See [model results](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/tuple.json).

The composition model uses an ideal private join to assign a fresh scope after all seven handshakes. It treats the surviving channel authentication as one ideal signer, exposes primary approval keys and assumes a trusted permit authority. For the object it idealizes the three independent exchange outputs, discloses the lattice and classical results, and substitutes independent reconstruction factors for XOR. It omits wire parsers, replay across concurrent operations, erasure, expiry and implementation side channels. The completed tuple model transports a triple through one ideal encapsulation on each link, then applies a transcript-bound combiner. A [second model](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/separate.pv) represents each encapsulation separately and combines the three results for key confirmation. It assumes a fresh ideal traffic key after successful confirmation. The [same seven properties, reachability, five negative controls and veto](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/separate.json) held under that assumption. Neither model proves the actual software.

A [more detailed candidate](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/composition.pv) with three separate encapsulations and explicit confirmation-dependent traffic terms exceeded a 600-second local limit. This outcome is inconclusive. The [run record](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/diversity/results/timeout.json) identifies the model and limit.

## Observations and limits

A general break of SHA-2 would affect transcript hashes, HKDF, HMAC and the chosen SLH-DSA variant together. The S case only concerns signature forgery. Multiple primitives also rely on common implementation, OS randomness and library components. Treating every named family as statistically independent would overstate the evidence. The experimental combiner has no computational security reduction here.

The sender can retain plaintext, and the recipient can copy it after release. Software keys, runtime memory, consent, clock trust, protected journals, rollback prevention, independent administration and hardware custody remain deployment assumptions. The stream leaks fragment count and traffic timing. The tests do not establish secure deletion, sustained-compromise recovery, general browser or device compatibility, denial-of-service resistance, certification or independent cryptographic review. Use synthetic data only.
