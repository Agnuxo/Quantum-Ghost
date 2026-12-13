# Security policy and threat model

**Research only.** No version has an external cryptographic audit, a production service or a supported deployment. Use generated test data only. Keep the scripted test harness away from network clients.

Read [the base channel analysis](base/SECURITY.md), [the QGL1 boundary](docs/SECURITY.md), [the QGL2 design decisions](quorum/DESIGN.md) and [the new verification report](quorum/REPORT.md).

## Experimental grouped signatures

[QGF2](performance/CONTRACT.md) is opt-in. Use disposable data only. Require a trusted local profile, enrollment roots and library configuration. Never use a failed operation to negotiate a different version. The attachment store can withhold data, serve stale content and observe access patterns. Keep the 80-byte approval references inside protected records. Verify membership, location, length, context and both signatures locally every time. Never load a provider selected by a peer. Concurrent role scheduling, the optional native signer and store availability introduce additional risks. The [symbolic tests](performance/REPORT.md) cover specific checks under idealized assumptions.

## Experimental multi-family profile

Use [QGF1](diversity/CONTRACT.md) with synthetic data only. Require pinned trust roots and distinct role keys. Forbid unauthenticated version selection, automatic fallback, component omission, mixed epochs, reused credentials and concurrent host ownership. The research harness emulates the signing authorities. All three KEM families are mandatory, while dual signatures protect authenticity. A break of both signatures could enable active impersonation. The tests cover idealized disclosures and explicit fixtures. They do not address common-mode failures such as loss of SHA-2, entropy, AEAD integrity, signing infrastructure or endpoints. Read the [measured limits](diversity/REPORT.md). Never import the deliberately public vector material as credentials.

## Dual approval and recovery

[QGC1](recovery/CONTRACT.md) adds an experimental second signature and a signed permit. The peer checks both vote signatures. The additional signer checks the permit. A stolen primary key can participate if the policy authority and second signer still authorize its use. The [measured controls](recovery/REPORT.md) include this outcome. The authorities, five Windows parties and journals share a lab trust domain. A second host holds the additional keys in the two-machine run. No physical trust anchor was established. An optional WebAuthn step used a virtual test authenticator.

Re-enrollment requires trusted control, new keys, protected state and authenticated bootstrapping. Never assume that a missing acknowledgment means a role is inactive. A signed cutoff cannot undo an operation already completed. Do not mix formats or downgrade after failure.

## What must be trusted

The attacker can observe, delay, suppress, replay, reorder and change network traffic. The reference model assumes honest initial setup, authenticated and current pins, a trusted consent path, unpredictable independent randomness, correct cryptographic providers, trustworthy clocks, isolated processing and no retained copies of sensitive inputs. An adversary who stores traffic is distinct from one who records the sender's working memory.

| Situation | Consequence |
|---|---|
| A and B have public metadata and recorded encrypted traffic | There is no API returning the local Cᵢ values. Confidentiality depends on the channel and wrapping primitives. |
| A kept the input or encryption key | A can disclose it. The system cannot force deletion or prevent an intentional alternative delivery. |
| B has U, V and one witness fragment after honest disposal | The remaining mask has uniform marginal uncertainty before considering the envelope. Full protection also depends on the cipher and uncompromised hosts. |
| A recipient has two valid grants or the capsule | Expiry cannot undo delivery. Anyone who kept the object can copy it. |
| A channel key was copied | The corresponding channel authentication is compromised. A separate approval credential is still required for that role. A copy of both credentials defeats the role check. |
| A signing service blindly approves requests | The local policy assumption has failed. A second key on the same host may provide no independent control. |
| A witness is unavailable before sending its ticket and acknowledgment | The operation stops. After complete deposit the host can select two available witnesses. Loss after selection of either required witness forces a new operation. |

The threshold concerns the reconstruction algorithm. W1, W2 and W3 each generates an independent local Cᵢ to wrap its own fragment. A single witness cannot recover the mask from one bare fragment. Witness keys do not retroactively protect data known to A. Cᵢ is neither a quantum outcome nor a third persistent identity. The design has no proof of malicious dealer security.

## Enrollment, rotation and revocation

1. Verify the directory authority's raw ML-DSA-65 public key fingerprint in two authenticated out-of-band channels. Establish role owners and approval-key custody independently. Require proof of possession in a local enrollment ceremony. Use distinct keys and providers for transport and approval.
2. Compare the ten SHA-256 public-key fingerprints with the operators. Bind all keys in canonical order and agree on an increasing epoch and an absolute UTC expiry. The sample [directory verifier](quorum/directory.py) checks a pure ML-DSA-65 signature over ASCII QGL2/directory, U32(epoch), U64(expiry in Unix seconds), and the 32-byte roster hash in the [specification](SPEC.md), concatenated in that order.
3. Persist a trusted maximum epoch and the currently accepted signed roster atomically in rollback-resistant host storage. The sample accepts a strictly newer roster. Reloading after a crash requires an independently authenticated current state or a strictly newer signed roster. The original directory sample holds the floor only in memory. The [supplemental gate](assurance/gate.py) persists a floor in SQLite and requires a newer signed enrollment after reopening. It assumes one serialized owner and an externally protected database. Never reset it to zero in a real installation.
4. Bind an authenticated application request to T, R, the selected pair, the expected encrypted object digest and the purpose before signing. Compare the operator view to the independently authenticated request. The host must refuse when this mapping is missing. Trusted callbacks in the example are for tests only.
5. On loss, revoke the local roster, cancel all operations, distribute a higher epoch with replacement keys through the trusted channel and require explicit acknowledgment by each host. Check the trusted clock and latest roster on every action. Reject on staleness, clock rollback, untrusted time or unavailable freshness data. The [retirement experiment](assurance/REPORT.md) measures same-host delivery and durable denial. Remote revocation latency and rollback-resistant storage remain unverified.

## Memory and availability

Each operation owns a fresh ephemeral handshake per pair. The per-direction record chain drops old values, with fresh asymmetric material only at the next operation. A compromised current chain permits deriving later keys in that direction until the operation ends. No post-compromise recovery claim applies to copied long-term credentials, retained chains, a compromised random generator or a persistently controlled host.

Witness keys stay in the application process. Writable buffers are overwritten where feasible and references released. Immutable objects, garbage collection, OS paging, backups, crash dumps, virtual machine snapshots and browser extensions prevent a proof of physical erasure. Never log live shares, keys, plaintext, secret capsules or test adapter traffic. Keep secrets out of serialization and retry state. Only the intended authenticated messages may contain live share material. Neither runtime establishes end-to-end constant-time behavior.

The host needs a separate watchdog able to terminate a stuck worker. Losing the required custody set can permanently strand ciphertext. No durable exactly-once processing is claimed. Padding conceals in-band size within the fixed class. It does not hide traffic timing, counts, direction, stable public identifiers, protocol selection or detached-object size.

## Reporting

Use a confidential issue on the project. Verify that the confidential setting is enabled before submitting. If private reporting is unavailable, request a private contact channel in a public issue without sensitive details. Include versions and a minimal synthetic example. Never attach credentials, actual key shares, active identities or personal data.
