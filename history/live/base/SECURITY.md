# Security scope and open questions

QGP/1 is an experimental proposal for review. Keep it away from production keys and confidential traffic. The design combines existing algorithms into a new protocol. Component-level evidence does not establish protocol security.

## Security goals

The intended channel provides mutual proof of possession of pinned ML-DSA-65 keys, explicit confirmation of a fresh ML-KEM-768 secret, and confidential, authenticated, ordered records within a session. The tests exercise those mechanisms against defined fixtures. Resistance to a general active or quantum adversary has not been proved.

| Assumption | Consequence if it fails |
|---|---|
| Both peer signing keys are pinned through an authenticated channel before use | Wrong enrollment authorizes the wrong peer. A fingerprint sent by an untrusted relay cannot bootstrap trust. |
| Signing credentials stay private and are revocable | A key holder can speak for that identity. The protocol cannot distinguish an original holder from a copy. |
| Fresh, independent randomness and a fresh ephemeral decapsulation key per session | Reuse can compromise isolation or repeat a record key and nonce. Never snapshot, serialize, fork or resume live sessions. |
| Trusted signing and cryptographic implementations | Side channels, provider errors or malicious code can defeat the wire checks. |
| Trusted application and OS, with ordered complete-frame delivery | An endpoint has plaintext access. An application that acts before authentication or commits a truncated stream can lose integrity. |
| Strict lifecycle and exhaustion handling | Stop on exceptions, timeout, transport failure or incomplete close. Create a new session with new ephemeral material. |

## Threats and observations

An observer may retain every packet, reorder bytes, replay messages, open concurrent connections and hold quantum memory. The channel exposes version, algorithm profile, stable identity fingerprints, context digests, record lengths and timing. Fingerprints enable linkability. Public service names are guessable. There is no metadata protection or anonymous mode.

The responder authenticates an offer before encapsulation. A valid old offer can still trigger verification and a fresh reply. A previous confirmation fails on a new transcript in the tests. This gives no availability guarantee. Limit outstanding handshakes, bytes and verification work independently. Do not equate transport delivery or local return from finish() with the peer receiving M4.

Records require a verified tag, not merely a valid length or a match in the C reader. Dropping a message causes the next sequence check to fail. If all later traffic disappears, a deadline or EOF is required. Commit an atomic object only after its authenticated ending. Limit failed authentications to one per session. A sender must abandon the session on ambiguous send failures.

Later theft of a signing key alone is intended to leave prior session material separate if ephemeral material is gone and the underlying assumptions hold. No forward-secrecy proof is claimed. Compromise of live traffic keys exposes that direction. There is no intra-session ratchet or post-compromise recovery. A newly enrolled session is necessary after remediation.

## Implementation boundary

The JavaScript bundle uses noble for lattice operations and Web Crypto for randomness, SHA-2, HKDF, HMAC and AES-GCM. The upstream implementation does not claim constant-time execution. Browser code is unsuitable for a threat model requiring assured timing resistance, hardware custody or reliable zeroization. Keys in the reference implementations are software-managed. JavaScript and Python garbage collection prevent guaranteed erasure. Some buffers are cleared and others are released. Stopping a session does not erase the identity.

The native-backed reference uses Python cryptography and its linked OpenSSL. It does not imply a validated FIPS operating mode. A portable implementation must check its own provider capabilities. Do not silently substitute prestandard Kyber or Dilithium. No speed, security category or security-bit claim applies to this complete composition. The 1 GiB cap is an engineering limit, not a proof of a multi-user GCM bound.

Public vectors deliberately disclose every fixture seed and session key. Live reference sessions do not expose a key-export method. Never provision a test value as a credential. The test harness exchanges public pins out of band in memory to emulate enrollment. Distribution of web code and trust anchors through the same compromised origin defeats the model.

## Relationship to the original experiment

The earlier Quantum Ghost Key simulation provides motivation only. In this protocol, A and B make a fresh shared C from a genuine encapsulation secret. C is present transiently in endpoint memory. Public history binds the messages through signatures and the key schedule. No physical qubit, geolocation, atomic clock, human identity test or exclusive observer enters the security claim. Control of a trusted endpoint may reveal the same C.

## Required independent work

1. Specify a formal authenticated key-exchange model with concurrent sessions, key compromise, transcript binding, explicit authentication, role separation and the concrete KDF.
2. Analyze security under quantum queries, multi-user bounds, composability, KEM implicit rejection and provider failure. Compare against established TLS-based solutions under matched requirements.
3. Independently audit parsers, entropy, side channels, failure handling and the signing-key lifecycle. Test actual device key stores, update paths and revocation.
4. Conduct blind interoperation with independent implementers over real transports. Assess denial-of-service limits, fragmentation, mobile power use and constrained hardware.
5. Freeze a stable version only after issues are resolved. Report suspected problems privately to the project's designated maintainer before any release. This draft has no operational disclosure service.
