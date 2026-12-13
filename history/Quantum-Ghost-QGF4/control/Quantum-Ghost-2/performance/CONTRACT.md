# QGF2 experimental wire contract

Francisco Angulo de Lafuente · 13 December 2026 · MIT

## Version and unchanged requirements

QGF2 incorporates the [QGF1 contract](../diversity/CONTRACT.md) with the following changes. Replace every literal ASCII QGF1 in the protocol, including the magic, suite, domain separators, stream, enrollment, session, record chains, signature and policy labels, with QGF2. Pin one profile and the trust roots through trusted configuration before opening a session. Reject an unknown profile. Never retry under another suite after a failure. Require new enrollment, key set and operation context on migration.

The KEM inputs, HKDF-SHA384 extraction and expansion, four-flight key confirmation, traffic key update, manifest, object setup, wrapped U, V, two-of-three C, ticket, padding, signed witness selection, permit, lease, journal and stream requirements carry forward. The encrypted object envelope is 4,124 bytes. Each nonempty fragment of at most 4,092 bytes requires its own transaction. No signature, vector or key from another fragment may substitute. All three witnesses must prepare. Two selected witnesses must release.

All strings below use ASCII. H is SHA-384, D is SHA-256, u8 is a single byte. P is the four-byte magic. Concatenation is denoted by ||. Lengths are exact. A role is one of A, B, 1, 2, 3. Use a separate transport identity and approval identity for each role.

~~~text
P = "QGF2"
S = "QGF2/ML-KEM-768+HQC-192-pqcrypto1+X25519/ML-DSA-65+SLH-DSA-SHA2-192f/HKDF-SHA384/AES256GCM"
primary(m) = ML-DSA-65.Sign(m)
dual(m) = primary(m) || SLH-DSA-SHA2-192f.Sign("QGF2/second" || H(m || primary(m)))
loc(blob) = H(S || "/attachment" || blob)
~~~

Compute the primary signature once. The second signer binds the actual 3,309-byte primary signature. Use pure mode with empty context. Verify the primary and the 35,664-byte secondary on every use. The 48-byte location is a lookup hint subject to verification. It grants no authority.

## Handshake attachments

Retain the ordered pairs AB, A1, A2, A3, B1, B2, B3. Every link has fresh, independent ML-KEM-768, HQC-192 and X25519 exchanges. Define BIND as B from section 3 of QGF1 with the new suite. For each flight kind k, form all the drafts sent by the same role R. In a response, check the exact received F1 including the trailing location. Every random32 field is fresh.

~~~text
draft1 = P || u8(1) || BIND || random32 || pk
draft2 = P || u8(2) || H(F1) || random32 || ct
leaf(pair,k) = H(S || "/leaf" || pair || draftk)
leaves = concatenated leaf(pair,k) in the order below
message = "QGF2/vector" || R || u8(k) || leaves
certificate = leaves || dual(message)
Fk = draftk || loc(certificate)
~~~

| Flight | Signer | Pairs in order | Certificate bytes |
|---|---|---|---:|
| 1 | A | AB, A1, A2, A3 | 39,165 |
| 1 | B | B1, B2, B3 | 39,117 |
| 2 | B | AB | 39,021 |
| 2 | 1 | A1, B1 | 39,069 |
| 2 | 2 | A2, B2 | 39,069 |
| 2 | 3 | A3, B3 | 39,069 |

The six certificates are public. Derive the signer, group size and leaf index from the expected link and flight. Require the exact frame length, type and version, exact certificate length, matching location, recomputed leaf at that index, both signatures under the pinned transport identity and correct BIND or H(F1). Reject before encapsulation or decapsulation if any check fails. Other members' hashes commit the signer to its group. A recipient can validate only the drafts it receives.

F1, F2, F3 and F4 are respectively 5,911, 10,231, 101 and 101 bytes. Include both trailing locations in the handshake transcript and all four full frames in the traffic salt and channel binding. Require the original confirmation MACs in order. The seven 32-byte channel bindings still enter the 224-byte manifest. The object exchange is separate.

## Approval attachments

For R = A or B, sign the original release decision in the new domain with its approval keys. The release digest binds scope, challenge Q, object digest, all ordered ticket hashes and the selected pair. Use fresh independent key32 and nonce12 values for each attachment. AES-GCM returns ciphertext followed by its 16-byte tag.

~~~text
voteR = dual("QGF2/vote" || R || releaseDigest)
aad = "QGF2/approval" || R || scope || Q || digest
blobR = nonce12 || AES-256-GCM(key32, nonce12, voteR, aad)
refR = loc(blobR) || key32
~~~

Publish the 39,001-byte blob once. Carry refR **only inside the existing authenticated encrypted records**. Never publish refR, log it or include it in a retrieval URL. Give the store only the 48-byte location. The fixture uses synthetic keys and data including an intentionally public test vector.

| Step | Direction | Body in the protected record | Body bytes |
|---|---|---|---:|
| 4 | A → B | wrappedU, refA | 140 |
| 4 | A → selected W | ticketHashes, selection, refA | 178 |
| 5 | B → selected W | ticket, refB | 232 |
| 6 | selected W → B | wrappedW, full dual witness vote | 39,065 |

As in QGF1, construct the unused step 4 and 5 frames but withhold them. Other steps and final flags remain unchanged. After the channel record authenticates, check reference length 80, exact blob size and location, then decrypt using the expected role and local authenticated context. Verify both signatures on the locally recomputed decision. B checks A before its own approval. Each selected witness checks A and B before granting. B verifies both distinct grants before opening the object. Require the original permit, one-use decisions, replay handling, authenticated padding and expiry checks.

## Implementation and operational constraints

- Accept an attachment from an untrusted source only after the checks above. Bound lookup time and bytes, reject absence or excess and discard remaining operation state on error. Production deployments would need store quotas and cleanup, clock and availability policies. The local fixture has no public retrieval API.
- Serialize state transitions within each role. Parallelize between independent roles only. Join outstanding work even on failure. Never share a signing context between workers. A failed operation cannot be resumed by reusing any signature. Concurrent operations against the same journal are outside the contract.
- Shared publishing exposes group membership patterns and timing. A missing sibling draft can stall its group. An unavailable store can block delivery. Public links and storage need their own metadata and availability analysis. A multicast or storage acknowledgment cannot replace a signature check.
- All Python role state can coexist in one host. Independent administrative control, hardware custody, resistance to sustained compromise, physical erasure, constant-time behavior and production readiness are unverified. See the [failure model and retirement procedure](../diversity/CONTRACT.md) and [measured limits](REPORT.md).
