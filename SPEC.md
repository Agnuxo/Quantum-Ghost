# QGO1 | Canonical object authorization and record specification

Version 1.0.0 · Experimental · Francisco Angulo de Lafuente · MIT

This document defines the final wire profile and the trusted local authorization contract. Historical wire formats are incompatible. Reject unknown versions, lengths, algorithms, extra data, duplicate roles, noncanonical order, replays, failed verifications, invalid state and expired operations. There is no negotiation. The caller must enforce one serialized execution per request and provision authenticated pins. There is no transport discovery or networking API.

## 1. Fixed conventions

All literals are exact ASCII without a terminator. Adjacent fields concatenate. Integers u8, u32 and u64 are unsigned big endian. Array indices start at zero. Random fields come from the platform CSPRNG. R(n) is a fresh independent draw of n bytes at every occurrence. D and H mean SHA-256 and SHA-384 over concatenated fields. Code names can differ. The following definitions control this document.

~~~text
P = "QGO1"
S = "QGO1/ML-KEM-768+HQC-192-pqcrypto1+X25519/ML-DSA-65+SLH-DSA-SHA2-192f/HKDF-SHA384/AES256GCM"
K(label,salt48,ikm) = HKDF-SHA384(ikm, salt48, info = S || "/" || label, length = 32)
M(L,HQ,X) = "L" || L32 || "H" || HQ32 || "X" || X32
AE(k,iv,m,ad) = AES-256-GCM(k, iv12, plaintext=m, AAD=ad), tag16 appended
Box(k,m,ad) = iv || AE(k,iv,m,ad), iv = R(12)
dual(m) = p || SLH-DSA-SHA2-192f.Sign(P || "/second" || H(m || p))
p = ML-DSA-65.Sign(m)
head(t) = P || u8(t)
loc(blob) = H(S || "/attachment" || blob)
~~~

Use pure signatures with empty external contexts. A public key is ML-DSA-65[1952] followed by SLH-DSA[48]. A signature has 3,309 + 35,664 = 38,973 bytes. Verify both components. The same ordered KEM tuple is used independently on five links and once inside the capsule.

| Component | Initiator public | Response | Secret |
|---|---:|---:|---:|
| ML-KEM-768 | 1,184 | 1,088 | 32 |
| HQC-192, pqcrypto 1.0.0 | 4,514 | 8,978 | 32 |
| X25519 | 32 | 32 | 32 |
| Total | 5,730 | 10,098 | 96 |

Concatenate public values and responses in row order. The responder creates a fresh X25519 key. Reject invalid inputs, including a null X25519 shared result. Use all three secrets in M. The fixed, experimental HQC encoding does not claim compatibility with future standards.

## 2. Encrypt the object first

Allowed input sizes are 1 through 4,092 × (2^32 − 1) bytes, also subject to host memory. The reference host needs memory proportional to the whole object. Split the exact input into consecutive blocks of at most 4,092 bytes. Only the last may be short. Do not expose a caller-supplied randomness source outside deterministic tests.

~~~text
N = ceil(size / 4092)
master = R(32)
header = P || R(32) || u32(N)                                      [40]
Ki = K("chunk/" || u32(i), H(S || "/payload" || header), master)
block_i = u32(length_i) || data_i || zero(4092 - length_i)         [4096]
frame_i = AE(Ki, zero(12), block_i, header || u32(i))              [4112]
wire = header || frame_0 || ... || frame_(N-1)
capsule = master || header || H(S || "/ciphertext" || wire)        [120]
~~~

Each derived key encrypts exactly once. Never reseal changed data under a reused master and header. The capsule is the only object payload accepted by the final host's authorization ceremony. Its plaintext stays inside the trusted endpoint boundary. Require the exact wire length, magic, count, matching header, full ciphertext commitment, every tag, canonical lengths, zeros and approved source digest before returning any application bytes. [Python](protocol/chunks.py) and [JavaScript](protocol/chunks.mjs) implement these rules for record parsing. The trusted host checks the approved digest. The [public two-block vector](protocol/object-vector.json) includes a 64-byte test tape, capsule, both keys and complete ciphertext in lowercase hexadecimal.

## 3. File policy, roster and authorization

Local metadata consists of a stable unpredictable token32, audience32, expected SHA-384 plaintext digest48, pinned device32, size, exclusive Unix expiry, and an ordered nonempty subsequence of 12, 13, 23. Physical seats name a two-witness selection. Logical slot 1 maps to the first selected seat and 2 to the second. A, B, 1, 2 is the only logical order. The issuer and operator public pins have 2,000 bytes each. Times and the sequence number are positive and smaller than 2^62. Epoch is a nonzero u32. The reference computes device = D(P || "/device" || bytes(AttestedCredentialData)), including AAGUID, credential length, credential ID and COSE key encoded by the pinned Python FIDO2 library.

~~~text
choices = concatenated ASCII pairs
F = D(P || "/file" || P || token || audience || expected || device ||
      u64(size) || u64(expiry) || u8(number of pairs) || choices)
owner = R(32)
sid = D(P || "/stream" || F || owner)
nonce = D(P || "/chunk" || sid || u32(1) || u32(0) || zero(32))
id = D(P || "/object-request" || F || u32(0) || nonce)
request = D(P || "/request" || id || audience || D(capsule) || choices)
anchor = D(P || "/authority" || issuer || operator)
lease = D(P || "/attempt" || anchor || request || u64(sequence) || seats || R(32))
intent = D(P || "/object-lease" || D(P || "/stream" || nonce) || request || lease)
keys = (transport2000 || approval2000) for A, B, 1, 2 in order
enrollment = P || "/roster" || u32(epoch) || u64(enrollmentExpiry) ||
             D(issuer) || D(operator) || seats || intent || keys     [16121]
domain = D(enrollment)
root = D(P || "/roster" || u32(epoch) || keys)
tx = D(P || "/session" || domain || nonce)
~~~

The issuer signs the enrollment with dual(). Pin both authorities, check epoch advancement, uniqueness and journal history for both component families. Reject reuse between roles, purposes or authority keys. Use fresh transport and approval credentials per attempt. The host chooses uniformly among allowed live unused pairs. The enrollment expires after at most 60 seconds in the reference implementation. The platform-specific policy, expected digest, token and audience are trusted inputs outside the network budget.

## 4. Five authenticated links

Ordered links are AB, A1, A2, B1, B2. The left letter initiates. In a flight, group by signer and link order. Transport keys are Ipk and Rpk. Each leaf authenticates one draft. A certificate concatenates all leaves of that signer in that flight and a single dual signature. For each receiver verify the complete certificate, location and its own leaf at the expected index. No association is resolved using a bare digest without verification.

~~~text
binding = D(S || P || link || root || tx) || D(Ipk) || D(Rpk)
draft1 = head(1) || binding || R(32) || initiatorPublic             [5863]
leaf(link,draft) = H(S || "/leaf" || link || draft)
certificate = leaves || dual(P || "/vector" || role || u8(flight) || leaves)
one = draft1 || loc(certificate1)                                  [5911]
draft2 = head(2) || H(one) || R(32) || response                     [10183]
two = draft2 || loc(certificate2)                                  [10231]
T = H(S || "/transcript" || one || two)
three = head(3) || T || HMAC-SHA384(K("finish/I",T,M),head(3) || T)   [101]
four = head(4) || T || HMAC-SHA384(K("finish/R",T,M),head(4) || T || three) [101]
end = one || two || three || four
traffic = H(S || "/traffic" || end)
manifest = concatenate D(P || "/channel" || end) for all links       [160]
scope = D(P || "/scope" || root || tx || manifest)
~~~

Each party verifies its incident link identifiers. The initial chain for each direction is K("record/I",traffic,M) or K("record/R",traffic,M). Set direction t to 16 or 17 respectively. Each direction has its own sequence starting at 0, at most four records, and an irrevocable final flag. Reject noncanonical flags, wrong sequence and changed traffic hash. The current record key is the first 32 bytes of HMAC-SHA384(chain,P || "/key"). Replace the chain with the first 32 bytes of HMAC-SHA384(chain,P || "/next"). Discard failed and closed sessions.

~~~text
clear = head(step) || body
aad = head(t) || traffic || u8(finalFlag) || u32(seq) || u32(len(clear)) [62]
record = aad || AE(recordKey, zero(8) || u32(seq), clear, aad)           [83 + len(body)]
~~~

## 5. Capsule, distributed C and authenticated observation

B independently generates a new KEM tuple and sends req = q32 || public5730 where q = R(32). A encapsulates and draws independent 32-byte G, U, V, p, pad1, pad2. G is the sender's encapsulation blind. It is deliberately distinct from C.

~~~text
base = H(S || "/setup" || scope || req || response)
part1 = p || pad1
part2 = (G XOR U XOR V XOR p) || pad2
wrap(r,k,m) = Box(K("share/" || r,base,k),m,S || "/share/" || r || base)
wu = wrap("A",L,U)             wv = wrap("B",HQ,V)
wi = wrap(i,X,part_i)          commits = D(w1) || D(w2)
salt = H(S || "/object" || base || wu || wv || commits)
envelopeKey = K("object",salt,M || "G" || G)
envelope = Box(envelopeKey,u32(120) || capsule || zero(3972),salt) [4124]
offer = response || wv || commits || envelope                     [14346]
digest = D(offer)
~~~

Each selected witness i generates its own Ci = R(32) **after** receiving its deposit. C means the ordered two-key vector (C1,C2). No role needs that vector during preparation. It is fixed before the observation. It is not a distributed key generation protocol for a common public key. Exposure of the sender's original deposits can bypass this escrow layer. C protects the ordinary ticket path, and the sender still knows the message and master.

~~~text
ai = R(32)
ticket_i = ai || Box(Ci,wi,scope || q || digest || i || ai)         [152]
hashes = D(ticket_1) || D(ticket_2)
Z = D(P || "/release" || scope || q || digest || hashes || "12")
permit = P || "/allow" || domain || tx || Z || u64(limit)           [114]
vote(r) = P || "/vote" || r || Z
~~~

Require exactly one explicit decision per attempt. Limit is the earlier of enrollment expiry and floor(current Unix seconds) + 30. A newly enrolled virtual CTAP2 credential is a test fixture. The trusted operator checks a server-side pending challenge D(P || "/user-verification" || R(32) || permit). Use origin https://approval.test, RP ID approval.test, WebAuthn user verification required on enrollment and assertion, and reject backup-eligible or backed-up credentials. Verify credential ID, origin, RP hash, challenge, client data, UP, UV and signature. Only after success may the operator issue dual(permit). Consume a pending decision on success, failed verification or endpoint interruption. Use the [W3C WebAuthn encoding](https://www.w3.org/TR/webauthn-3/) and browser JSON adapters. The measured JSON includes only assertion options and response, ASCII JSON with sorted keys, no optional whitespace, URL-safe unpadded base64 for binary fields and escaped non-ASCII. Registration and external UI metadata are excluded.

The primary approval signer signs vote(r). Its second custodian recomputes Z, checks that primary signature, signed permit, current enrollment, expiry and unspent state, then signs the second component. For r = A or B use a detached blob = Box(k,dual(vote(r)),P || "/approval" || r || scope || q || digest), k = R(32). A reference is loc(blob) || k. Validate the reference, authenticated blob and complete signature. The two witnesses sign directly.

Each B-to-witness decision includes a distinct return secret bi = R(32) generated after B's approval. After verifying A and B and obtaining its own approval, witness i generates fi = R(32). The earlier B-to-witness secret and the fresh witness contribution jointly protect Ci inside a separate authenticated return record.

~~~text
ad_i = H(S || "/observation" || i || scope || q || digest || Z || D(ticket_i))
returnKey_i = K("grant/" || i, ad_i, "B" || bi || "W" || fi)
grant_i = fi || Box(returnKey_i,Ci,ad_i)                            [92]
~~~

| Step | Path | Body | Size | Final |
|---|---|---|---:|---|
| 0 | B to A | req | 5,762 | 0 |
| 1 | A to B | offer | 14,346 | 0 |
| 1 | A to i | q, digest, wi | 156 | 0 |
| 2 | i to A | D(ticket_i) | 32 | 1 |
| 2 | i to B | ticket_i | 152 | 0 |
| 3 | B to A | digest, hashes, "12" | 98 | 1 |
| 4 | A to B | wu, reference A | 140 | 1 |
| 4 | A to i | hashes, "12", reference A | 146 | 1 |
| 5 | B to i | ticket_i, reference B, bi | 264 | 1 |
| 6 | i to B | grant_i, dual(vote(i)) | 39,065 | 1 |

A checks the echoed digest, hashes and pair against both witness acknowledgements. Each witness checks the ticket commitment and slot. B verifies both grant signatures and opens the two return boxes and tickets, checks the original wrap commitments, decapsulates, authenticates the four wrappers and reconstructs G from U, V and the first halves of part1 and part2. It opens the envelope, checks the length and zero padding, verifies D(capsule) against the held request, and authenticates all records. Reject omission or substitution. Do not release partial data.

## 6. State, interruption and byte accounting

Claim the stable token under F and owner in both file stores before encryption. Missing stores, wrong identities, changed ownership and duplicate claims fail. Use an attempt ledger with a fresh lease. An early confirmed loss after preparation, votes or the first grant may abort and reauthorize on another unused pair. Fence the attempt and both records before requesting the second grant. No automatic retry past that point. Commit both endpoint chains using D(P || "/chain" || nonce || Z), finish the ledger and both durable records, recheck clocks and return bytes to the caller. A cancel action applies to the whole token. Only two confirmations count as a completed cancellation. No distributed atomic commit is claimed.

Use nondecreasing sampled wall and monotonic time and reject invalid or expired readings. Never extend the object cutoff. At authorization clamp both budgets to the permit limit using the initial clock pair and the current clock pair, retaining the earliest bound through retries. A terminal refusal can consume the token permanently. Clocks, ownership and journals are trusted locally. Plaintext can exist in RAM before final return.

The five links use 20 handshake frames. Steps 0–6 use 16 encrypted records. Five certificates and two detached approval blobs are distributed by authenticated reference. Count each once for **456,371** bytes, or count every planned recipient for **768,815** bytes. One signed enrollment and one signed permit add **55,094 + 39,087 = 94,181** bytes. The one-attempt application total is **862,996 + 40 + 4,112 × N + assertion JSON bytes**. An interrupted attempt can budget attachments the receiver never reads. This is serialized application accounting, excluding the packet network, registry setup and local I/O.
