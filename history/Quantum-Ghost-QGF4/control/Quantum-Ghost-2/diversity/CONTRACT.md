# QGF1 fixed experimental wire contract

Francisco Angulo de Lafuente · 13 December 2026 · MIT

The protocol retains the A + B + C release architecture from [QGL2](../SPEC.md) and the separate role approval and permit checks of [QGC1](../recovery/CONTRACT.md). QGF1 has its own magic, wire lengths and key schedule. Pin the version and trust anchors through a trusted host. A failed parse, expired policy, failed signature, missing input, changed context or rejected approval terminates the operation. Never retry under an older suite. Serialize calls including callbacks. The wire implementations require a trusted host for enrollment, consent, monotonic clocks and a single active operation per journal.

## 1. Suite and assumptions

| Algorithm | Encoded sizes in bytes | Status |
|---|---|---|
| ML-KEM-768 | public 1,184 · ciphertext 1,088 · secret 32 | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |
| HQC-192, pqcrypto 1.0.0 | public 4,514 · private 4,602 · ciphertext 8,978 · shared 32 | [NIST selected HQC](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf). Standardization in progress. This experimental encoding is pinned to [the provider](https://pypi.org/project/pqcrypto/1.0.0/). |
| X25519 | public 32 per direction · shared 32 | Classical [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html). Reject all-zero results. |
| ML-DSA-65 | public 1,952 · signature 3,309 | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) |
| SLH-DSA-SHA2-192f | public 48 · private 96 · signature 35,664 | [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) |

Use pure signatures with empty context, [HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) with SHA-384, HMAC-SHA-384 and AES-256-GCM with 12-byte nonces and 16-byte tags. The named FIPS publications specify individual algorithms. There is no claim of validated modules or an approved composite protocol. A vendor label on HQC does not establish a final FIPS. HQC was available, so Classic McEliece is absent. Other revisions of HQC may be incompatible even when names agree.

Concatenate fixed-length byte strings in the given order. Encode labels in ASCII with no terminator, numbers as unsigned big-endian integers and a single byte for types and steps. Use D = SHA-256, H = SHA-384. P is the four bytes QGF1. Suite string S is exactly

~~~text
QGF1/ML-KEM-768+HQC-192-pqcrypto1+X25519/ML-DSA-65+SLH-DSA-SHA2-192f/HKDF-SHA384/AES256GCM
~~~

A dual public key is ML-DSA || SLH-DSA. A dual signature over m consists of ML-DSA(m) = p followed by SLH-DSA("QGF1/second" || H(m || p)). Require both, including for the enrollment, authorization and retirement authorities. Applications must not treat SLH-DSA as a KEM. It protects authenticity.

## 2. Trust bootstrap and ordering

Roles are A, B, 1, 2, 3. Each has distinct transport and vote public keys in that order. Let L be these ten dual public keys in role order. Pin two further dual keys for enrollment I and policy J. Every ML component and every SLH component must be distinct across all twelve. The enrolled host verifies the issuer's dual signature over E, checks validity and atomically records each component fingerprint and a strictly increasing epoch before activation. A signed cutoff can only advance or preserve the floor. Expiry is exclusive. Use positive uint32 epochs, positive uint64 Unix times below 2^62 and a maximum 60-second lease with a monotonic timer. Reject backwards jumps and storage errors. Use a protected, serialized journal per role. Local SQLite requires external anti-rollback protection.

~~~text
E = "QGF1/roster" || u32(epoch) || u64(expiry) || D(I) || D(J) || L
domain = D(E)
root = D("QGF1/roster" || u32(epoch) || L)
tx = D("QGF1/session" || domain || nonce32)
cutoff = "QGF1/retire" || D(I) || u32(through)
~~~

For automatic fragmentation, agree on a fresh random stream ID of 32 bytes and a positive uint32 count via trusted host intent. Divide the input into successive 4,092-byte blocks with a final nonempty block of at most 4,092 bytes. Each block runs a new enrollment, independent handshakes, exchange, shares, challenges and approvals. Start previous at 32 zero bytes and index at zero.

~~~text
nonce32 = D("QGF1/chunk" || streamID || u32(count) || u32(index) || previous)
previous = D("QGF1/chain" || nonce32 || releaseDigest)
~~~

Commit the second equation after authenticated completion. Reject missing, repeated, out-of-order or extra commits. Buffer the result until the count and terminal commitments agree. Abandon both endpoint states on failure. The local driver supplies both copies of the initial descriptor and compares commitments. Separate hosts need an authenticated way to confirm that agreement. A standalone operation may instead supply an independent random nonce32.

## 3. Seven authenticated channels

Use AB, A1, A2, A3, B1, B2, B3 in that order, with the first party initiating each. Fresh public offer pk is ML-KEM || HQC || X25519. Response ct is the two corresponding ciphertexts followed by the responder X25519 public key. Both produce independent secret inputs l, h, x in that order. Discard the ephemeral private keys after use. The Python and Node fixtures expose no remote key-management API.

~~~text
K(label,salt,ikm) = HKDF-SHA384(ikm, salt, S || "/" || label, 32)
M = "L" || l || "H" || h || "X" || x
ctx = P || pair || root || tx
B = D(S || ctx) || D(initiatorKey) || D(responderKey)
F1 = P || 01 || B || random32 || pk || dualSignatureOfPrecedingFields
F2 = P || 02 || H(F1) || random32 || ct || dualSignatureOfPrecedingFields
T = H(S || "/transcript" || F1 || F2)
F3 = P || 03 || T || HMAC(K("finish/I",T,M), P || 03 || T)
F4 = P || 04 || T || HMAC(K("finish/R",T,M), P || 04 || T || F3)
full = F1 || F2 || F3 || F4
traffic = H(S || "/traffic" || full)
binding = D("QGF1/channel" || full)
~~~

The four flight lengths are 44,836, 49,156, 101 and 101. Confirmations use the transcript prefix available when computed. Traffic secrets include all four flights. Derive separate initial chain keys K("record/I",traffic,M) and K("record/R",traffic,M). A record uses the first 32 bytes of HMAC(chain,"QGF1/key"). Advance using the first 32 bytes of HMAC(chain,"QGF1/next"). Use a nonce of eight zero bytes and the uint32 directional sequence, starting at zero. The 62-byte associated header is P || direction || traffic || final || u32(sequence) || u32(plaintext length). Direction is 16 or 17 decimal. Final is 0 or 1. At most four records per direction. The plaintext is P || step || body, with exact lengths below. Include the 16-byte tag. Require exact order and final flags. A unilateral final closes that sending direction. Destroy unused links on abort or completion.

## 4. Object and share assignment

The host distributes the seven bindings in order as the 224-byte manifest. Each endpoint verifies all locally held links. Set scope = D("QGF1/scope" || root || tx || manifest). B generates a fresh 32-byte challenge Q and a separate ephemeral triple public key for the object. A encapsulates against that key. Build a new M from **only the object exchange**. The seven full handshake transcripts enter through the manifest.

~~~text
request = Q || objectPK
base = H(S || "/setup" || scope || request || objectCT)
G,U,V = three independent uniform 32-byte strings
C = G XOR U XOR V
W1 = p || q
W2 = (C XOR p) || r
W3 = (C XOR q) || (C XOR r)
~~~

Here p, q and r are independent random 32-byte masks. For pairs 12, 13 and 23 XOR respectively the first/first, second/first and second/second halves. A keeps the wrapped U. B receives wrapped V. Each witness receives one separately wrapped W. For role R, define label = "share/" || R, and associated data = S || "/" || label || base. A wrap is a fresh nonce followed by AES-GCM with K(label,base,input). Use l for U, h for V, and x for each W with distinct role labels. Witnesses add a separate one-use ticket encryption layer.

~~~text
commits = D(wrappedW1) || D(wrappedW2) || D(wrappedW3)
salt = H(S || "/object" || base || wrappedU || wrappedV || commits)
key = K("object",salt,M || "G" || G)
envelope = nonce12 || AES-GCM(key,nonce12,u32(n) || payload || zeroPadding,salt)
offer = objectCT || wrappedV || commits || envelope
digest = D(offer)
~~~

The padded plaintext remains exactly 4,096 bytes. The envelope remains 4,124. Check length from 1 through 4,092 and zero padding after authentication. The key transcript contains the full setup through all wrap commitments. Later ciphertext, tickets and selected witnesses enter the signed release digest. Including future signatures in a key needed to create their input would be circular.

## 5. Release

| Step | Direction | Body | Body bytes | Final |
|---|---|---|---:|---|
| 0 | B → A | request | 5,762 | no |
| 1 | A → B | offer | 14,378 | no |
| 1 | A → each W | Q, digest, wrappedW | 156 | no |
| 2 | W → A | D(ticket) | 32 | yes |
| 2 | W → B | ticket | 152 | no |
| 3 | B → A | digest, ticketHashes, selection | 130 | yes |
| 4 | A → B | wrappedU, voteA | 39,033 | yes |
| 4 | A → W | ticketHashes, selection, voteA | 39,071 | yes |
| 5 | B → W | ticket, voteB | 39,125 | yes |
| 6 | selected W → B | wrappedW, voteW | 39,065 | yes |

A ticket contains challenge32 || nonce12 || AES-GCM(localRandomKey32,nonce12,wrappedW,scope || Q || digest || role || challenge32). Keep each local key private and spend once. Concatenate D(ticket) in 123 order. All three are needed at preparation. Accept only the two ASCII bytes 12, 13 or 23 as selection. Generate the packets for all witnesses and forward steps 4 and 5 only to the selected pair. B proposes the pair and every acting role signs it. The stream fixture draws uniformly among the three pairs. A must compare its original intent and acknowledgments, and B must compare the offered digest with trusted intent before permit issuance.

~~~text
releaseDigest = D("QGF1/release" || scope || Q || digest || ticketHashes || selection)
voteR = dualSignature("QGF1/vote" || role || releaseDigest)
authorization = "QGF1/allow" || domain || tx || releaseDigest || u64(deadline)
~~~

The policy authority signs the authorization after a separate consent decision. Each local approval custodian recomputes the digest, verifies role membership, primary signature, trusted permit and deadlines, then signs at most once. Deadline governs countersigning. Lease validity governs delivery. W checks its ticket commitment and both endpoint votes before granting. B verifies A, both selected witnesses, the two wrapped-share commitments and all wrap tags. Recover G and authenticate the object. Prohibit a second release.

## 6. Retiring a compromised family

1. Stop new operations and quarantine the affected suite. Send signed cutoff records while the authorities remain trustworthy. If both signatures or bootstrap keys are suspect, reestablish trust out of band. Stop existing leases locally and account for delayed or missing notices.
2. Select a reviewed replacement matching the role, including independent implementation and side-channel evaluation. Assign **a new magic and suite identifier**. Freeze encodings, dimensions, KDF labels, component order and test vectors. Never permit a missing input, optional signature, algorithm offer or fallback.
3. Preserve the A + B + C split and fixed encrypted envelope. Change exchange and authorization records as needed. Rotate all enrollment and role keys. Distribute new pins, version floors and a fresh epoch through authenticated administration.
4. Repeat all disclosure subsets including combined losses, dual-signature controls, mixed implementations, cost and symbolic tests. Reject stale records and predecessor versions. Permit only the new profile on activation.
5. Where policy permits, obtain a fresh authorized release of retained data and encrypt it again with new randomness. Old captured traffic cannot be repaired retroactively. A cutoff cannot undo an approved plaintext copy.
