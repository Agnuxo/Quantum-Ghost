# Quantum Ghost Live · QGL2 research profile 0.2.0

Francisco Angulo de Lafuente · 12 December 2026 · MIT

This document specifies the experimental quorum extension. The [original QGL1 profile](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/docs/PROTOCOL.md) and its measured results remain separate. Implementations must explicitly select one profile. Never fall back between profiles. Read [the design constraints](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/quorum/DESIGN.md) and [security assumptions](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/SECURITY.md) first.

## 1. Trusted inputs

Roles in order are A (sender), B (recipient), 1, 2 and 3 (witnesses). Each has a pinned ML-DSA-65 channel public key and a distinct pinned ML-DSA-65 approval public key, each 1,952 bytes. All ten keys must be different, independently enrolled and associated with the expected operator. The approval credential belongs in a separate control domain. Authenticated enrollment and distribution of transaction T happen before opening channels. T is a fresh uniformly random 32-byte identifier. Only one active instance of each role is permitted per T.

Use ASCII literals without terminators, unsigned big-endian integers, strict octet lengths and raw concatenation in the equations. Let H be SHA-256, F be SHA-384, Sig be pure ML-DSA-65 with an empty algorithm context and signatures of 3,309 bytes. The authenticated directory epoch e is a positive uint32. Each Kᵢ below concatenates that role's channel and approval public keys, in that order.

~~~text
P = "QGL2"
R = H(P || "/roster" || U32(e) || KA || KB || K1 || K2 || K3)
context(pair) = P || pair || R || T
ordered pairs = AB A1 A2 A3 B1 B2 B3
~~~

Each pair is two ASCII octets. Its first role initiates an independent QGP2 channel. All randomness uses the platform cryptographic generator. No handshake or object randomness may be reused.

## 2. QGP2 hybrid transport

The [base handshake](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/base/SPEC.md) supplies the ordered transport contract and its restrictions. The precise QGP2 changes follow. A type is a single byte in hexadecimal. Write h(t) = "QGP2" || t. Each side validates exact magic, length, message type, signatures, expected context and pins before processing dependent secrets. I and J are the channel public keys in pair order. ni and nr are 32-byte nonces. Use fresh ML-KEM-768 and X25519 keys for each operation. Reject invalid encapsulation keys and all-zero X25519 shared secrets.

~~~text
U1 = h(01) || H(context) || H(I) || H(J) || ni || ek[1184] || xi[32]
M1 = U1 || SigI(U1)
U2 = h(02) || F(M1) || nr || ct[1088] || xr[32]
M2 = U2 || SigJ(U2)
t  = F("QGP2/transcript" || M1 || M2)
ss = ML-KEM-768 shared secret [32] || X25519 shared secret [32]
k(label) = HKDF-SHA-384(ikm=ss, salt=t, info="QGP2/" || label, length=32)
M3 = h(03) || t || HMAC-SHA-384(k("finish/I"), h(03) || t)
M4 = h(04) || t || HMAC-SHA-384(k("finish/R"), h(04) || t || M3)
channel = H("QGP2/channel" || M1 || M2 || M3 || M4)
~~~

M1, M2, M3 and M4 have 4,658, 4,514, 101 and 101 bytes. The responder must verify M3 before producing M4. The initiator must verify M4 before opening. Both peers drop handshake secrets. The session exposes the public channel digest for local binding. This construction uses the same component families as hybrid TLS. It is a distinct, experimental derivation with no formal hybrid reduction.

Each direction starts with its own chain value k("record/I") or k("record/R"). For each record derive both outputs from the old value, then discard it. DATA is 00, FINAL is 01. Sequence starts at 0 in each direction and 63 must be FINAL. No gaps, retries, resumption or rollback are permitted.

~~~text
record_key = first32(HMAC-SHA-384(chain, "QGP2/key"))
next_chain = first32(HMAC-SHA-384(chain, "QGP2/next"))
header = h(10 or 11) || t || flag || U32(sequence) || U32(8192)
block = U32(n) || content[n] || zero[8188-n]
wire = header || AES-256-GCM(record_key, zero[8] || U32(sequence), block, header)
~~~

Direction 10 is initiator to responder. Reverse is 11. The last GCM argument is authenticated associated data. Use a 16-byte tag appended to the ciphertext throughout. Each wire record has 8,270 bytes. Verify all header fields, AES-GCM tag, n in 0 through 8,188 and all padding bytes before releasing content. Authentication or state failure is terminal. A symmetric chain alone cannot heal compromise. Use fresh, uncompromised credentials and new independent handshakes for every object.

## 3. Application and credentials

Collect the seven channel digests in pair order into one 224-byte manifest M. Every role checks its own entries against its completed channels. All votes commit to the same M. The host supplies the public manifest, never intermediate secrets. A mismatch on any channel used for approval prevents the necessary agreement. The unused third witness cannot vouch for a channel it never saw.

~~~text
X = H(P || "/scope" || R || T || M)
V = recipient share [32]              Q = recipient challenge [32]
U = sender share [32]                 K = object key [32]
S = K XOR U XOR V
E = nonce[12] || AES-256-GCM(K, nonce, U32(n) || data[n] || zero[4092-n], X || Q)
D = H(E)
~~~

Draw each of K, U, V, Q and nonce independently. Data must contain 1 through 4,092 bytes. E has 4,124 bytes. For larger inputs the secret capsule in [Section 8 of the original specification](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/docs/PROTOCOL.md) fits, provided that dedicated credentials bind the application mode. The larger detached object still leaks length. The archived 64 MiB measurements cover the original profile only.

A draws fresh independent 32-byte pads p, q and r. The first and second halves of each fragment are shown below.

~~~text
F1 = p         || q
F2 = (p XOR S) || r
F3 = (q XOR S) || (r XOR S)
~~~

To recover S, XOR the first halves of 1 and 2, the second half of 1 and first of 3, or the second halves of 2 and 3 respectively. In isolation each fragment is uniform for every S. The statement assumes fresh uniform pads and considers the bare shares. It does not apply to a sender that kept its own inputs.

Each witness i independently generates Cᵢ [32], challenge zᵢ [32] and nonce vᵢ [12]. It immediately wraps the fragment, retains the local key in volatile state and returns a ticket of 124 bytes. The witness verifies the exact ticket digest before unwrapping. Cᵢ never travels on the wire.

~~~text
Tᵢ = zᵢ || vᵢ || AES-256-GCM(Cᵢ, vᵢ, Fᵢ, X || Q || D || ASCII(i) || zᵢ)
L = H(T1) || H(T2) || H(T3)
Y = two selected witness identifiers in ascending ASCII order, one of 12, 13 or 23
Z = H(P || "/release" || X || Q || D || L || Y)
vote(i) = SigApproval(i)(P || "/vote" || ASCII(i) || Z)
~~~

Each approval statement has 42 bytes. The host independently verifies transaction intent, current roster, identity, object and policy before returning a signature. A raw digest is insufficient human-readable context. The local callback receives the 42-byte statement and a separate copy of the public fields root, tx, manifest, q, digest, hashes and pair, respectively R, T, M, Q, D, L and Y. Recompute X and Z from these fields and verify the exact role-prefixed statement against them. Match R, T, D, the intended role, allowed pair and purpose against an independently authenticated request from the sender’s trusted host. During offer creation the sender MUST supply a synchronous local on_offer (JavaScript onOffer) callback. After encryption and before emitting any packet, it receives the public root, tx and digest fields. Record that triple with the intended object and purpose using the trusted host request context. Only an explicit true result permits dispatch. Refuse later approval unless the received triple exactly matches this record. Refuse missing or conflicting context. Neither supplied implementation creates that external trust channel. The test callbacks recompute the binding with dummy consent.

## 4. Message and state table

Every application record carries P || uint8(step) || body. A row per witness means three records unless specified. Each recipient checks the channel, step, exact body length, flag and binding values. Sequence numbers are implicit from the order on each direction.

| Step | Direction | Body | Body bytes | Flag |
|---:|---|---|---:|---|
| 0 | B to A | Q, V | 64 | DATA |
| 1 | A to B | E | 4124 | DATA |
| 1 | A to each witness | Q, D, Fᵢ | 128 | DATA |
| 2 | Each witness to A | H(Tᵢ) | 32 | FINAL |
| 2 | Each witness to B | Tᵢ | 124 | DATA |
| 3 | B to A | D, L, Y | 130 | FINAL |
| 4 | A to B | U, vote(A) | 3341 | FINAL |
| 4 | A to each witness | L, Y, vote(A) | 3407 | FINAL |
| 5 | B to each witness | Tᵢ, vote(B) | 3433 | FINAL |
| 6 | Two distinct witnesses to B | Fᵢ, vote(i) | 3373 | FINAL |

- A waits for 0, emits 1, verifies all three acknowledgments and step 3, then authorizes 4 once and becomes spent.
- B emits 0, collects the offer and all tickets, confirms the host proposal Y while validating its tickets, returns 3 and verifies 4 before authorizing 5. B requires exactly the two distinct step 6 grants specified by Y with valid approvals under the same Z, reconstructs K and authenticates E. Before a single local return it must check the 4,096-byte decrypted block, require 1 ≤ n ≤ 4,092 and verify every trailing byte is zero. B abandons the unused witness link.
- Each witness accepts a single deposit, emits both step 2 records, verifies A and B votes, the local ticket commitment and membership of its own role in Y. Step 4 and 5 packets for a nonselected witness are discarded by the host. On local approval it consumes its key before returning its grant once. All three are needed during enrollment and deposit. The host coordinates both endpoint queues. Require all six step 2 deliveries in the corresponding trusted inbound queues before proposing Y to B. The B API validates tickets during collect. The A API consumes and validates queued acknowledgments with step 3 during sender. B cannot independently detect a delayed acknowledgment to A and may emit step 3 prematurely if its host is faulty. No step 4 response is allowed without all verified acknowledgments. The host may discard the unselected witness after those deliveries. Its later absence is the only tolerated loss. A missing or invalid step 2 delivery or loss of a selected witness requires a new transaction. Selection is immutable from step 3.
- The host serializes every operation. Except for the permitted absence above, it must abort the transaction on failure, denial, suspension, restore or deadline. All endpoints test the locally active roster and nondecreasing clock before and after each public call. Lifetime is 60 seconds from local creation. Use a trusted host watchdog outside the worker. Cancel idle endpoints, enforce a bounded operator response time, and terminate the isolated worker if a callback never resolves. In JavaScript abort marks a busy call as cancelled, clears any currently held U, V and Cᵢ instance fields and prevents a pending operation from returning a successful result. Local copies and runtime internals may remain. It cannot force another promise to settle. In Python the host must also bound blocking callbacks. No retry or durable exactly-once mechanism is provided.

Seven handshakes and 21 generated records total 239,288 bytes when two witnesses grant. Discarding the two nonselected step 4 and 5 records before dispatch leaves 19 transmitted application records and a theoretical 222,748 bytes including handshakes. The test counter measures generated bytes. This excludes public manifest and transaction distribution, enrollment, routing, outer transport, failed attempts, detached storage and out-of-band operator interactions. The packet count and timing still reveal metadata.

## 5. Reproduction

[Python](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/quorum/quorum.py) · [JavaScript](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/quorum/quorum.mjs) · [Test instructions](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/quorum/README.md) · [Threat model](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/SECURITY.md) · [Measurements and limitations](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/blob/v1.0.0-research.5/quorum/REPORT.md)
