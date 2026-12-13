# Protocol changes for QGF2.1 and QGF2.2

Francisco Angulo de Lafuente · 13 December 2026 · MIT · Experimental

## Scope and compatibility

Use the [QGF2 contract](performance/CONTRACT.md) and its [QGF1 foundation](diversity/CONTRACT.md). This delivery includes a frozen research.5 control. QGF2.1 adds a host protocol for ordered files. QGF2.2 changes the participant set and the wire version. The two axes compose. An operator must pin the release engine and the authorization unit locally before enrollment. An incoming packet can never negotiate them. Reject unknown versions. Abort on any error. Never retry under a weaker configuration.

| Host decision | Original engine QGF2 | Selected engine QG22 |
|---|---|---|
| Strict page, default | All three witnesses prepare. Fresh authorization for every page | Only the authorized pair prepares. Fresh authorization for every page |
| One indivisible file, separate experiment | All three prepare once | Selected pair prepares once |

The second row changes the revocation and disclosure unit. It requires a separate application decision. Do not select it automatically based on size or network conditions.

Notation uses ASCII, big-endian unsigned integers and concatenation ||. D is SHA-256. H is SHA-384. Use a cryptographic random source for all fresh values. Each profile still requires ML-KEM-768, HQC-192, X25519, ML-DSA-65 and SLH-DSA-SHA2-192f. Selected witnesses use distinct keys, both signature families and a separate one-use local approval custodian. All ordinary consent and lease checks remain mandatory.

## 1. Strict QGF2.1 transfer

The trusted host pins a file digest H(file) and a positive size. Let count = ceil(size / 4092) with count below 2^32. Before the first approval, validate the entire source. Keep a private local scratch index of HMAC-SHA384 values under a fresh 32-byte key over u32(index) || exact page. Recheck each page immediately before using the bytes. On any mismatch fail the transaction. This prevents a modified later page from entering a new approval after a valid first pass.

~~~text
sid = first32(H("QGF2.1/intent" || magic || fresh32 || H(file) || u64(size)))
previous = 32 zero bytes
nonce[i] = D(magic || "/chunk" || sid || u32(count) || u32(i) || previous)
previous = D(magic || "/chain" || nonce[i] || releaseDigest[i])
~~~

In the direct strict QG22 profile, set the enrollment intent for page i to D("QG22/stream" || nonce[i]) and use nonce[i] as the session nonce. For a test nonce consisting of ascending bytes 00 through 1f, the [expected 32-byte intent](evidence/postreview/sole_selected.json) is `1a3a2038f51ad0931e9a48a98a3323498f0fc1cf31bf364c499ed4353b88609a`. The optional coordinator uses its own attempt lease for standalone requests as specified below.

The trusted endpoints initialize the same descriptor out of band. Both compute the chain independently, starting at i = 0. For every page repeat the full enrollment, exchanges, challenges, fresh U, V, C shares, permit and all approvals. Each payload has 1–4,092 bytes. Verify all releases, the end position, matching final chain and the trusted digest. Journal growth on disk is expected. The worker does not collect all plaintext, frames or receipts in a list.

The local lab re-encrypts approved pages in private temporary storage under a fresh AES-256-GCM key, u96(i) and sid as associated data. It materializes the private output only after every release and the full digest check. Recheck every temporary tag, length, digest and EOF. Flush and publish using a no-replace hard link on a trusted local filesystem. A second publisher must fail. The sender knows the plaintext, G and the object key before authorization. The recipient reconstructs G on release. A participant with access to memory or the original can retain plaintext. Refusal prevents further approvals and final publication. It cannot retract a completed page. There is no resume of authorization state. A failed transfer must start a fresh operation.

## 2. QGF2.2 selected witnesses

### Enrollment

Use magic QG22 and replace every literal QGF2 protocol domain of the underlying release engine with QG22. Enroll the two endpoints and exactly two selected members of the three-witness roster. In the wire protocol the four logical slots are A, B, 1, 2. Slot 1 is the first physical witness in seats, slot 2 the second. Seats is exactly one of ASCII 12, 13 or 23, ordered and distinct. The enrollment authority authenticates the binding from the operator's physical roster to these keys. The local adapter emulates this trusted step and cannot establish independence of operators. The enrollment signature covers the mapping, an opaque 32-byte intent and the freshly issued keys in slot order.

~~~text
E = "QG22/roster" || u32(epoch) || u64(expiry) || D(issuer) || D(operator)
    || seats || intent || eight dual public keys in transport, approval order
domain = D(E)
root = D("QG22/roster" || u32(epoch) || eight dual public keys)
tx = D("QG22/session" || domain || nonce32)
~~~

Require 10 distinct ML and 10 distinct SLH public keys including issuer and operator. Verify the dual enrollment signature. Anchor each local journal to D("QG22/bootstrap" || issuer || operator || physicalRole). Check local membership and slot mapping before attaching a custodian. Bind manifest, votes and permit to the session. Replaying a signed vector under a changed mapping changes the expected tx. Trusted local configuration supplies the allowed pairs. Unavailability is a scheduling signal, never proof of authority. If only one pair is acceptable, pin it.

### Channels and release

Five links connect all active peers required for this transaction in order AB, A1, A2, B1, B2. Removing the two links to the omitted witness changes the trust graph. Its acknowledgment and preparatory participation no longer exist. Each remaining link keeps its own ephemeral triple exchange and both confirmation MACs. The object has its own sixth triple. Offer vectors have three and two leaves, followed by reply vectors of one, two and two leaves. The manifest has 160 bytes. The two ticket hashes together occupy 64 bytes. All statements bind the actual mapping through tx. The on-wire pair field refers to slots and is always ASCII 12.

~~~text
C = G XOR U XOR V
share1 = freshPad32 || freshRandom32
share2 = (C XOR freshPad32) || independentRandom32
~~~

Use the same freshPad32 in both expressions and discard after use. The independent random tails retain fixed 64-byte input lengths. Each wrapper authenticates both halves. Recover C by XOR of the leading halves of both authenticated shares. Both selected witnesses are required for this attempt. There is no placeholder state for the third witness.

| Field | Bytes |
|---|---:|
| Signed enrollment with one signature pair | 55,094 |
| Permit with one signature pair | 39,087 |
| Offer body to B | 14,346 |
| Step 3 body | 98 |
| Step 4 body to B | 140 |
| Step 4 body to each witness | 146 |
| Step 5 body per witness | 232 |
| Step 6 body per grant | 39,065 |
| Frames / detached publications / recipient fetches | 36 / 7 / 15 |

All 36 frames are forwarded. The five public certificates and two encrypted approval attachments use the QGF2 checks with the new suite. Both endpoints and both witnesses must approve with their distinct keys. No group verifies on behalf of another group. B verifies two grants, both commitments, all share wrappers, transcript binding, padding and object tag before release.

### Replacement and ambiguous results

The [local coordinator](selected/gate.py) is an additional application-level guard. Its caller supplies a unique stable request token, intended recipient identifier, content digest and ordered authorized pair list. The allowed pair list must be a nonempty subsequence of (12, 13, 23), in that order without repetition. Encode each pair as two ASCII digits and concatenate without a separator. For example, (12, 13) contributes the four bytes 1213. The request digest and the fresh attempt lease are computed as follows.

~~~text
request = D("QG22/request" || token32 || audience32 || D(payload) || authorizedPairs)
anchor = D("QG22/authority" || issuer || operator)
lease = D("QG22/attempt" || anchor || request || u64(sequence) || seats || random32)
~~~

Use lease as the signed intent. The issuer, the operator and the authenticated delivery application must agree on recipient identity. The scheduler excludes the most recently aborted pair for that request before its first draw, including after a ledger reopen. Within the call, it draws uniformly from allowed and available pairs that have not been tried or excluded. The ledger rechecks eligibility under a write transaction. No alternative means no automatic retry. Serialize all work against a host. Store the intent ledger in protected local storage. Its persistent state machine uses compare-and-set transitions on the token, digest, lease and prior state.

~~~text
unused -> preparing -> refused
                    -> aborted -> preparing under a different pair
                    -> fenced  -> finished
~~~

Only a positive signal from the trusted local availability monitor before the final grant request may mark the current attempt aborted. Discard all roles and create a fresh enrollment, channels, nonces, commitments, permits and approvals with renewed consent. Never transplant grants. Record the fence durably before requesting the second grant. A missing acknowledgment after that point can mean successful delivery. Both fenced and finished are terminal for retries. A crash leaving preparing also blocks automatic retry. An identical token cannot authorize different content or audiences. Administrative recovery after ambiguous failure is outside the experiment. This is a conservative at-most-once gate within a trusted ledger. Distributed consensus and exactly-once delivery are outside its claims.

The demo, page and bulk throughput tests use direct single attempts. The coordinator is exercised separately. Use the same token across retries through this gate. A new token represents a new request. An application bypassing the gate has no durable cross-attempt guarantee.

## 3. Experimental atomic file profile

A trusted endpoint explicitly chooses one indivisible file. Generate a fresh master32 and id32 per attempt. Reject empty, oversized and noncanonical lengths. Count uses the same ceiling rule. Seal each page using [HKDF-SHA384](https://www.rfc-editor.org/rfc/rfc5869.html) and [AES-256-GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final) with a 16-byte tag.

~~~text
header = "QG21" || engineMagic || id32 || u32(count)
aad[i] = header || u32(i)
key[i] = HKDF-SHA384(master32, salt=id32, info="QG21/page" || aad[i], length=32)
record[i] = AES-GCM(key[i], u96(i), zeroPadTo4092(page[i]), aad[i])
wire = header || record[0] || ... || record[count-1]
descriptor = header || u64(size) || master32 || H(wire) || H(file)
request = D("QG21/object" || header || u64(size) || H(wire) || H(file))
nonce = D("QG21/session" || request || fresh32)
~~~

The **180-byte descriptor is a bearer secret**. Carry it only inside a fresh, fully authorized QGF2 or QG22 object. Never log the descriptor. QG22 uses request as the direct single-attempt intent. Never reuse the same master and identifier for another serialization. The public file vector contains deliberately disclosed synthetic test material.

Pin the trusted file digest and profile before release. Check header, count, exact file size, every tag, zero padding, ciphertext hash, plaintext hash and EOF. Use private temporary staging and publish only once all checks pass. The encrypted transport may be copied in installments. Verify its existing prefix against the trusted source, the pinned size and the full wire digest. Partial downloads authorize nothing. Resumption is local ciphertext copy recovery only. No permit, ticket or grant resumes.

A file key disclosure affects the full file. Changing the unit removes per-page consent, per-page exchange renewal and mid-file revocation after release. These properties remain available only in the strict path.

## 4. Threat boundary

These are local research fixtures. Bootstrap trust, private directories, non-rollback storage, sufficient disk, trustworthy time, exclusive journal ownership, correct cryptographic providers and actual independent parties are external requirements. There is no physical key attestation, distributed election, authenticated service discovery, operating-system erasure guarantee or network implementation here. Signer compromise, deliberate retention at an endpoint, total host compromise and correlated infrastructure failures remain open. No fallback is allowed.
