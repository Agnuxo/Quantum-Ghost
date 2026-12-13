# Quantum Ghost Protocol · QGP/1

Editor and original concept — Francisco Angulo de Lafuente · ORCID 0009-0001-1634-7063  
Candidate 0.1.0 · 12 December 2026 · MIT · Experimental · Independent review requested

This is a portable application-layer specification. It defines exact bytes and state transitions for two peers with previously authenticated public keys. No user interface, operating system, network service, remote account, clock, quantum hardware or particular programming language is part of the wire contract. QGP/1 is an original composition under evaluation. No standards body or vendor endorsement is implied.

## 1. Scope and roles

A is the initiator I. B is the responder R. C denotes ss, the transient 32-byte common secret established by ephemeral key encapsulation. A new session MUST use a new encapsulation key pair, responder encapsulation randomness and nonces. No long-term shared C file exists. Neither the order of public bytes nor their hash supplies secrecy. If either endpoint is compromised, the attacker may obtain C or plaintext.

Both endpoints MUST already have an authenticated 1,952-byte pure ML-DSA-65 public key for the other role, a different local signing key and identical nonempty context bytes of length 1 through 255. The caller defines those bytes unambiguously for a service, environment and purpose. No implicit Unicode, DNS or URL normalization occurs. Never accept a key merely because it arrived with a packet. Resolve revocation, key rotation and peer authorization outside this version before opening a session.

Use a reliable ordered message transport. Exactly one complete frame per invocation. Use the fixed lengths below or the record length when adapting a stream. Treat every header as untrusted until tag verification. Enforce the length bound before allocating the body. An outer delimiter is not part of QGP. Refuse unknown versions, unsupported primitives and malformed inputs. No legacy fallback, negotiation, resumption, 0-RTT, unauthenticated early data or in-band key enrollment exists. Any incompatible revision MUST use a new magic value.

## 2. Notation and fixed suite

All strings in quotes below are ASCII bytes without a terminator. || means byte concatenation. U32 is four unsigned octets in network order. Byte offsets start at zero and end offsets are exclusive. H is SHA-384. D is SHA-256. HMAC uses SHA-384 with the full 48-byte tag. Equality of authenticators requires cryptographic verification. Use OS-quality cryptographic randomness and reviewed primitives.

| Function | Fixed choice | Encoding |
|---|---|---|
| Key establishment | FIPS 203 ML-KEM-768 | 1,184-byte encapsulation key, 1,088-byte ciphertext, 32-byte secret |
| Authentication | FIPS 204 pure ML-DSA-65 | Raw public key, 3,309-byte signature with empty algorithm context |
| Key derivation | RFC 5869 HKDF-SHA-384 | Separate, labeled 32-byte outputs |
| Content | AES-256-GCM | 96-bit nonce, ciphertext followed by 128-bit tag |

Use the standardized forms, including the FIPS 203 encapsulation-key check. Reject invalid or noncanonical keys as required by the provider specification. ML-KEM implicit rejection does not authenticate a peer. Signature verification and key confirmation are mandatory. This suite is post-quantum-only for key establishment and signatures. Hybrid TLS, if present, is a separate layer.

## 3. Four-flight handshake

```text
I / A                                                    R / B
new ephemeral key              M1   ------------------>  verify I and context
verify R, decapsulate          M2   <------------------  encapsulate once
prove possession               M3   ------------------>  verify I confirmation
verify R confirmation          M4   <------------------  send R confirmation
OPEN                     DATA or FINAL in each direction      OPEN
```

Every header begins with four octets Q = "QGP1" followed by exactly one type octet. Type values are hexadecimal. Write hdr(t) = Q || t. A signature always covers the entire unsigned prefix of its own frame, including the magic and type. Each side validates the expected role, exact length, type and bindings before any dependent state transition. The two nonce fields are independently sampled 32-byte values.

### M1 · I to R · 4,626 bytes

```text
U1 = hdr(01) || D(context) || D(pkI) || D(pkR) || nI || ek
M1 = U1 || Sign(skI, U1)
```

The field offsets are 0, 5, 37, 69, 101, 133 and 1317 for the signature. R checks the context, both pinned fingerprints in role order and signature under pkI. Only then may it encapsulate to ek. A replay of M1 can consume work but cannot by itself authorize an application action.

### M2 · R to I · 4,482 bytes

```text
(ss, ct) = ML-KEM-768.Encaps(ek)
U2 = hdr(02) || H(M1) || nR || ct
M2 = U2 || Sign(skR, U2)
T  = H("QGP1/transcript" || M1 || M2)
```

Offsets are 0, 5, 53, 85 and 1173 for the signature. Verify the M1 digest and the signature under pkR before decapsulation. The initiator MUST consume its ephemeral decapsulation key at most once. Both sides use the exact signed frames. A transcript reconstructed from parsed and reserialized data is inadmissible unless its bytes are identical.

### Derivation and explicit confirmation

```text
PRK = HKDF-Extract(salt=T, IKM=ss)
K(label) = HKDF-Expand(PRK, info="QGP1/" || label, L=32)
F_i = K("finish/I")     F_r = K("finish/R")
K_i = K("record/I")     K_r = K("record/R")
M3 = hdr(03) || T || HMAC(F_i, hdr(03) || T)
M4 = hdr(04) || T || HMAC(F_r, hdr(04) || T || M3)
```

Both confirmation frames are 101 bytes. R verifies all of M3 and sends M4 before any record. I verifies all of M4 before any record. Deliver M4 before any later record on the ordered transport. R has evidence that I knew the key when M3 was made. R does not learn whether M4 arrived without a subsequent response. Erase or release ss, PRK, ephemeral keys and confirmation material as soon as possible. Session secrets must never enter logs, persistent retransmission caches or serialization APIs.

## 4. Ordered records

```text
direction = 10 for I to R, 11 for R to I    (hex)
flag      = 00 for DATA,   01 for FINAL
header    = hdr(direction) || T || flag || U32(sequence) || U32(length)
nonce     = eight zero octets || U32(sequence)
record    = header || AES-256-GCM-Seal(K_sender, nonce, plaintext, AAD=header)
```

K_sender is K_i for I and K_r for R. T occupies bytes [5,53), flag is at offset 53, sequence is at 54 and plaintext length is at 58. The header has 62 bytes. Total size is 78 + length. Plaintext may contain 0 through 16,384 arbitrary bytes. A record is never padded implicitly. Each sending direction uses a distinct key, starts at sequence zero and advances by one after each authenticated record. Sequence 65,535 MUST be FINAL. No wrap, skip, parallel send, duplicate acceptance or counter recovery is permitted. A new session is required beyond this limit. One direction carries at most 1 GiB including the last payload.

On reception check exact size, opposite direction, T, flag, next expected sequence and bounds. Verify the full GCM tag before releasing any bytes. A FINAL may carry data and permanently closes the sender's direction. The peer may still send until its own FINAL. Both finals are required for clean completion. EOF without a required FINAL is truncation. For atomic objects, buffer or stage data and commit only after authenticating the object-ending FINAL. A valid partial stream is not a complete file.

## 5. State and errors

| Role | Start | Waiting | Open condition |
|---|---|---|---|
| I | emit M1 | receive M2, emit M3, await M4 | M4 verified |
| R | await M1 | emit M2, await M3 | M3 verified and M4 emitted |

Use one state instance per connection. All calls MUST be serialized. Reject a concurrent API call locally without executing a second operation or disturbing the first call. The adapter must serialize shutdown with any in-flight call. Any protocol error is terminal for that instance and MUST release its session state. Close the outer connection without sending a QGP error frame. Expose a generic failure to the caller. Never retry encryption with the same key and nonce. On a send failure abandon the session. Enforce local handshake deadlines, quotas and idle timeouts. Avoid observable distinctions between signature, KEM and tag failures. Application delivery, denial-of-service protection and connection cleanup belong to the transport adapter.

## 6. Integration assumptions

Use TLS 1.3 or an equivalently protected delivery channel in real deployments. Prefer the X25519MLKEM768 transport group where supported. QGP does not detect or attest the outer TLS group. A browser cannot trust code supplied by a compromised origin. Distribute trusted code and pins independently of an untrusted relay. Physical presence, real-world identity, metadata privacy, deniability, post-compromise recovery and automatic revocation are outside scope. No production deployment is recommended before independent analysis of this exact composition and its implementations.

See SECURITY.md for residual risk, REFERENCES.md for standards, and vectors/ for cross-implementation fixtures.
