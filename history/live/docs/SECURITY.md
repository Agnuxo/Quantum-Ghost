# Trust boundaries and open work

**Experimental use with synthetic inputs only.** Neither profile has a third-party security audit, production approval, hardware trial or certification. There is no operational key service.

## Which claim is justified?

| Claim | Scope | What would invalidate it |
|---|---|---|
| A snapshot of one or two data registers hides the chosen bit | Ideal single-copy phase model after encoding, fixed input pair and no auxiliary record | Additional access, including prior knowledge, side information, all three outcomes or control of a preparation device |
| The isolated score cannot exceed 5/8 | Independent uniform inputs, ordinary quantum correlations, two separated outputs without communication after inputs, every trial scored | Signaling, a shared input source correlated with the devices, joint output processing or discarding failures |
| A and B cannot reconstruct a fresh key from their two bare shares | Independent uniform draws, honest setup and loss of all other secret state | A kept the key, W supplied its share, weak entropy, a memory copy, or collusion with the custodian |
| The library gates a grant on approvals | A single trusted transaction with authenticated pinned roles and uncompromised local policy | A host bypasses the state machine, supplies unconditional approval or restores a stale copy of state |

**The two mechanisms are separate.** In the laboratory M is a physical qubit in a simulated Hilbert space. In QGL1 W is a separate authority with a temporary classical share S. QGP/1 calls its own transient handshake secret C. None of these terms are interchangeable. No measured bit, simulator output or game score is used as a key or as a release credential.

The modeled challenge choices are initially local. The traveling qubit can convey information about them. In particular B and M have computational-basis parity equal to the current x bit on arrival. The proof protects the phase bit in a specified snapshot. It does not conceal all gate choices. Using a real measurement to learn the parity can change subsequent behavior. The game is a mathematical diagnostic, without an untrusted-referee deployment claim.

## Proposed deployment decisions

1. Keep the two-party QGP channel available when only two trust domains exist. A third process in either compromised domain adds no independent veto.
2. Use a separate W only when a distinct custodian really controls the grant. That operator must have an independently authenticated policy source, a trusted clock, a protected key provider, expiry and cancellation. The experimental host hooks are the integration boundary. W can withhold access permanently by losing the share.
3. Before any pilot, establish authenticated enrollment, protected signing, versioned key lists, revocation deadlines, offline rules, recovery, rollback handling and independent code distribution. Use audited implementations and test the actual target device. This release intentionally contains no live credentials or key directory.
4. Keep object-level idempotency records if durable exactly-once behavior matters. A digest or receipt is not a distributed transaction. Custodians must not authorize opaque object digests without an external policy identifying their meaning.
5. The base channel uses a single post-quantum KEM, with no internal classical hybrid or continuing ratchet. The role exchanges expose metadata and stable credentials to certain observers. Read the [base security boundary](../base/SECURITY.md). Timing, process isolation, physical wiping, malicious origin scripts and hardware custody have not been independently evaluated.

## Validation still required

The finite approval model abstracts channels as ordered, authenticated events. It excludes cryptographic compromise, actual scheduling, application side effects, stale snapshots, arbitrary message concurrency and transcript security. A missing grant approval is detected in a deliberately weakened model. This does not constitute a protocol proof. Obtain a formal concurrent-channel assessment, a blind implementation and a review of the exact key lifetime and adverse failure cases before any deployment.

The literature includes [NIST guidance on KEMs](https://csrc.nist.gov/pubs/sp/800/227/final), [GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final), and [key management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final). Standards covering the individual primitives do not certify QGP or QGL1.


## Detached objects

The optional storage format in Section 8 of [the protocol](PROTOCOL.md) separates blob transport from the approval channel. Anyone who obtains a valid capsule and the corresponding blob can recover the object offline. The complete system relies on preventing unauthorized copies at A and B. A custodian cannot authenticate a human-readable description by inspecting an opaque envelope digest. Require a trusted binding to the intended object and mode. Protect storage metadata and bound memory before reading any blob. Successful capsule release can precede a missing or invalid blob. Any separate proof of end-to-end content delivery would need its own authenticated mechanism.
