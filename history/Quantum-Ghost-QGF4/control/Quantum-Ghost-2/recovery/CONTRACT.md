# QGC1 dual approval contract

Francisco Angulo de Lafuente · Experimental protocol · MIT · 13 December 2026

This document specifies an opt-in change to [QGL2](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/SPEC.md) for controlled interoperability tests. Implementers need that contract and this one. Do not select profiles based on an unauthenticated peer offer. A QGC1 failure terminates the operation. Do not retry under QGL2.

## 1. Encoding and trust bootstrap

Use concatenation in the equations, ASCII labels with no terminator, SHA-256 for H, and unsigned big-endian integers. Use pure ML-DSA-65 with an empty context, 1,952-byte public keys and 3,309-byte signatures. Each participant independently pins the enrollment issuer I and the permit issuer P. Domain governance must keep their decisions separate from transport, role approval and secondary custody. The lab emulates these roles under one owner.

Order roles by A, B, 1, 2 and 3. Let L contain the ten transport and primary vote public keys in QGL2 order, followed by five secondary keys in role order. Require 17 distinct keys including I and P. Let e be a positive uint32, d the exclusive expiry in Unix seconds and N a fresh 32-byte operation nonce. Timestamps are encoded as uint64 and restricted to 1 through 2^62 − 1.

~~~text
E = "QGC1/roster" || U32(e) || U64(d) || H(I) || H(P) || L
D = H(E)
T = H("QGC1/session" || D || N)
R = H("QGL2/roster" || U32(e) || first_19520_bytes(L))
~~~

Verify I's signature over E. Check expiry and a strictly increasing epoch. Commit e and the fifteen public key fingerprints atomically before making this enrollment live. Reject any key already accepted by this journal in any role. Store the authority pair's digest as the namespace anchor. A role MUST use one serialized owner per protected journal. The SQLite reference stores public data and needs host protections against rollback, concurrent activation, database replacement or deletion. A local history only knows enrollments it actually accepted.

Use one enrollment per transaction. Each custodian generates one fresh key at trusted startup, reports its public key for enrollment and checks that its assigned key is in E. Accept no export commands. A new process starts with a new key and requires new enrollment. A running custodian limits its lifetime to at most 60 seconds after activation as well as d. Use wall time and elapsed time, stop on a detected backwards jump, and enforce deadlines inside the host too.

## 2. Channels and object

Start all seven QGP2 exchanges from the base contract. The exact context input before the QGP2 context hash is

~~~text
"QGC1" || two_byte_pair_label || D || T || "/fixed128"
~~~

The seven transcript bindings in order AB, A1, A2, A3, B1, B2, B3 form M (224 bytes). Retain QGL2's application prefix, object, deposit, acknowledgment, ticket and pair-selection encodings. Q is the 32-byte challenge, F the encrypted envelope hash, J the ordered 96 bytes of ticket hashes and Y one of ASCII 12, 13, 23. F is distinct from the lab's expected plaintext digest.

~~~text
X = H("QGL2/scope" || R || T || M)
Z = H("QGL2/release" || X || Q || F || J || Y)
~~~

The sender knows the original object. Each witness generates its own wrapping key. No protocol can recover exclusivity over retained plaintext. All three witnesses participate in preparation. Only the two named by Y are needed for the subsequent grants.

## 3. Authorization

The trusted policy authority MUST independently check the association between the intended object, purpose, transaction, current enrollment, selected witnesses and pending request. Never treat a digest alone as human-readable consent. The fixture checks synthetic metadata and emulates this act. A permit expires at time t with t ≤ d.

~~~text
W = "QGC1/allow" || D || T || Z || U64(t)
permit = Sign(P_private, W)
primary_i = Sign(primary_private_i, "QGL2/vote" || role_i || Z)
counter_i = Sign(secondary_private_i, "QGC1/cosign" || D || role_i || H(primary_i))
~~~

The primary and secondary signatures are both required. Each selected secondary custodian sees N, M, Q, F, J, Y, t, permit and its own primary signature on a trusted local control path. It must recompute D, R, T, X and Z, check lengths, verify the permit, verify the primary signature and ensure it is authorized for Y. A and B always participate. Refuse missing, expired or changed inputs. Sign once, discard signing ability and check deadlines before returning. The secondary attests that it saw a valid permit. The application peer verifies the secondary and primary signatures. It relies on the custodian for permit policy and the application journal for its own current authority. The expiry t limits signing. It does not expire an already issued grant.

The experimental browser gate computes a one-use challenge H("QGC1/user-verification" || random32 || W). A policy issuer using this gate checks the expected origin and relying party, requires user verification, checks the bound statement and consumes the challenge even on failure. Registration trust, authenticators with independently verified hardware properties and a human intent display remain external. WebAuthn supplements ML-DSA authorization without changing any QGP2 primitive.

## 4. Approval records

Append exactly one counter signature immediately after the original primary signature at steps 4, 5 and 6. The recipient checks the counter signature against the primary bytes using the role's enrolled secondary key, then verifies the primary against the reconstructed vote before use. Reject the entire call on either failure. Each inner body below excludes the unchanged 5-byte QGL2 prefix and step.

| Step | Direction | Body length | Padded plaintext |
|---|---|---:|---:|
| 0 | B to A | 64 | 128 |
| 1 | A to B | 4,124 | 4,224 |
| 1 | A to witnesses | 128 | 256 |
| 2 | Witness to A | 32 | 128 |
| 2 | Witness to B | 124 | 256 |
| 3 | B to A | 130 | 256 |
| 4 | A to B | 6,650 | 6,784 |
| 4 | A to witnesses | 6,716 | 6,784 |
| 5 | B to witnesses | 6,742 | 6,784 |
| 6 | Witness to B | 6,682 | 6,784 |

Use the [fixed128](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/assurance/compact.py) length, sequence, final-bit, zero-padding and authenticated-header rules, with the 3,456-byte blocks replaced by 6,784-byte blocks. Each record costs 78 more bytes on the protocol wire. Preserve the final bit and directional sequence for every channel. Step 4 and 5 packets for the unselected witness need not be dispatched.

## 5. Retirement and restart

~~~text
notice = "QGC1/retire" || H(I) || U32(through)
retirement_signature = Sign(I_private, notice)
~~~

Verify the signature, reject a lower cutoff, persist the inclusive floor and disable the active lease, even for an equal cutoff. A process must enforce live status on entry, after callbacks and before returning an operation. Signed authorization cannot retract an earlier disclosure. If acknowledgments are missing, treat affected roles as unconfirmed, stop the transaction, and withhold further permits. A timeout is a transport failure. It is never proof of enforcement.

The trusted controller sends the same notice to the five custodians. Their control responses contain H(notice), carried over the trusted connection. These are local process receipts. A retired process has no active signing key. A restart of the application journal requires a later enrollment. A cutoff of 4,294,967,295 is terminal. Do not reset counters or reuse the namespace. Disable the old authority, authenticate a new issuer pair separately and use a distinct protected store with fresh keys.

For recovery, first reestablish trusted control and isolate any compromised participants. Retire the affected deployment and stop outstanding sessions. Re-enroll with entirely new role keys and fresh channel handshakes. If I or P was compromised, replace the trust bootstrap as well. A host that remains compromised can still authorize or observe future operations. The lab tests fresh-key resumption and failure of earlier credentials. It does not test physical remediation.
