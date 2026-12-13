# What the additional approvals protect

**Quantum Ghost Live · Experimental QGL2 extension 0.2.0**  
Francisco Angulo de Lafuente · 12 December 2026 · [ORCID](https://orcid.org/0009-0001-1634-7063)

## Result

Two of three witnesses completed release alongside both endpoint approvals in every scheduled case. The sender knows the original plaintext before encryption. No threshold construction can take that knowledge away from a sender who chooses to preserve it. This result is therefore conditional on honest preparation, disposal of transient inputs and independent custody.

The [pre-implementation design](DESIGN.md) and [canonical specification](../SPEC.md) distinguish the object mask S from a witness's independent wrapping key Cᵢ. The witness generates Cᵢ locally. Neither endpoint receives it. An endpoint retaining the original fragment can bypass the need to unwrap that fragment. The three local wrapping keys do not become an independently generated content key.

## Measured controls

The [raw results](measurements.json) contain 21 approvals across seven Python and Node role placements. Each placement used pair 12 with 1 byte, pair 13 with 1,063 bytes and pair 23 with 4,092 bytes. Size and pair are confounded. These measurements do not support latency comparisons between payloads or witness pairs.

| Measurement | Result |
|---|---:|
| Successful recoveries with matching digests | 21 / 21 |
| Expected negative results in Python | 88 / 88 |
| Expected negative results in Node | 88 / 88 |
| Handshake bytes | 65,618 |
| Protected records | 21 × 8,270 bytes |
| Total generated protocol bytes | 239,288 |
| Local time from first handshake call through recovery, minimum / median / maximum | 22.988 / 76.888 / 141.286 ms |

These times include scripted local operations and process communication where applicable. They exclude identity creation, external transport, human decision time, revocation distribution and shutdown. The harness counts generated packets. Omitting two unused packets before transmission gives 222,748 bytes by calculation. No external traffic measurement was made. Timing is descriptive. The sample is too small for a performance guarantee.

The harness exercises role-specific denials, use of each transport credential in place of its approval credential, signatures over changed statements, ticket and share substitutions, repeated consumption, stale sessions, changed frame fields, replay across transactions, live expiry and local revocation. Nine aborted prefixes run in each all-Python and all-Node series. Each expected rejection is checked at the receiving operation. The tests sample field offsets and states. They do not exhaust all byte strings, schedules, collusion paths, operating systems or hostile implementations.

## Mathematical controls

For one bit and fixed S, each individual witness holds two bits. Enumerating all eight choices of p, q and r gives each possible fragment twice under either value of S. Independence follows for the 256-bit construction with fresh independent pads at every bit. Any pair recovers S by canceling one pad. With a fixed envelope, confidentiality also depends on the cipher, input distribution and endpoint behavior. In particular, the sender and one witness can always disclose a retained original. A recipient and one witness lack the second fragment only under the stated absence of prior copies or grants.

A separate signature experiment accepted a copy of the complete active signing credential. This is the expected counterexample to a universal impersonation-detection claim. A transport credential alone did not authorize a grant under a separately pinned approval public key. Local enrollment tests covered authority verification, changed expiry, rotation, stale epochs, revocation, deadline and clock rollback. They used an in-memory authority and floor.

## Symbolic evidence

ProVerif 2.05 ran two intentionally separate models over an adversarial public network. The models use perfect cryptographic constructors. Read the [exact results](formal.json).

- [Channel](channel.pv) verifies three injective event correspondences from final acceptance back through responder finish, initiator confirmation and responder reply. The symbolic session secret stays unavailable to the network. The successful event is reachable. This model fixes an honest pinned pair and models the hybrid as one ideal encapsulation mechanism.
- [Release](release.pv) verifies four injective correspondences from a successful release to A, B and the two selected witness votes on the same binding. Both symbolic wrapping keys stay unavailable to the network. Release is reachable. This model abstracts one selected pair and authenticated setup. It signs an ideal grant and abstracts the content shares, closure and local policy.
- [Controls](formal.py) removed both checks of B's approval, disclosed a wrapping key, or omitted the second grant check. Each change falsified the corresponding property. The two reachability queries ask whether success is impossible. A false answer is expected in both original models.

There is no composed end-to-end cryptographic proof. These models do not verify concrete HKDF assumptions, parsing, revocation, corrupted principals, entropy, zeroisation, colluding operators, physical devices, key copying, malicious code, a concurrent directory or persistence across crashes.

## Comparison

| Design | Mechanism | Relevance to this experiment |
|---|---|---|
| [Signal Double Ratchet](https://signal.org/docs/specifications/doubleratchet/) | Symmetric sending and receiving chains plus new key-agreement inputs | QGP2 evolves each direction but introduces fresh agreement only on a new operation. It has no continuous post-compromise recovery claim. |
| [Noise](https://noiseprotocol.org/noise.html) | Named handshake patterns, a transcript hash and transport cipher states | This project defines its own frames and approval semantics. It has no Noise compatibility or inherited proof. |
| [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) and [hybrid key agreement](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) | Negotiated groups and a standardized channel security architecture | QGP2 has a fixed suite and manually authenticated pins. It cannot inherit TLS security guarantees or replace the browser trust store. |

The cryptographic building blocks are described by [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final), [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) and [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869). No NIST validation or independent audit of this composition is asserted.

## Observations

The extension adds redundancy after a successful deposit and a second credential check. It increases wire cost and the number of trust relationships. A deployment needs a separate implementation team, a combined threat model covering corruptions, hardened key storage, tested revocation distribution and operational recovery exercises.

No physical key material is generated by the GHZ simulator. Neither a disturbance rate nor a finite-key extraction rate can be inferred from these experiments. A physical key-distribution study would need a separate source model, sampling plan, error correction leakage accounting, privacy amplification and composable finite-key analysis. No change was made to the original registered study.

## Specification review and corrections

An internal, separate-context AI review of the English specification and both source implementations identified five issues. It was not an external laboratory or human audit. A second reading identified two more corrections and two clarifications. The sender now records the encrypted object digest in the local offer callback and the recipient clears its temporary uncopied frame before awaiting consent. Both runtimes exercise missing acknowledgments and refusal to commit the object binding. The release description now distinguishes host queue delivery from cryptographic validation, and generated bytes from packets actually dispatched. A final pass identified two edge cases. Python now rejects mutable pair inputs. The JavaScript implementation checks cancellation immediately before entering the local consent and object registration callbacks. Regression tests exercise both early cancellation paths, as well as a delayed response after cancellation. Any side effect initiated before cancellation is outside the rollback boundary. The [regression script](regressions.py) tests the corrections with disposable inputs. Its results are separate from the 176 cases.

| Review objection | Resolution and check |
|---|---|
| Ambiguous loss after deposit | Both ticket and acknowledgment must arrive. Both runtimes recovered after the unused witness was shut down. Removing a ticket blocked collection. |
| Operator given only an opaque digest | The callback receives the public binding components and independently recomputes the signed digest in the harness. A trusted host still has to authenticate the human meaning of the object. |
| Pair choice was a host convention | Bind the ordered pair in every approval. A validly addressed but unselected third witness rejected the operation in both runtimes. |
| Canonical envelope checks were absent from the text | Require nonempty bounded length and zero padding. Both implementations rejected authenticated synthetic envelopes with zero length or a nonzero trailing byte. |
| A pending approval could block cancellation | Mark JavaScript calls cancelled even while pending and check again after approval. A delayed synthetic approval could not emit a grant after cancellation. A separate watchdog remains necessary for callbacks that never return. |

[Regression output](regressions.txt) · [Threat model](../SECURITY.md) · [Reproduction steps](README.md)
