# QGL1 · One-object release profile

**Experimental specification 1.0.0 · 12 December 2026 · MIT**  
Francisco Angulo de Lafuente · [ORCID](https://orcid.org/0009-0001-1634-7063)

## 1. Contract

A sender A offers one object to a recipient B. A third role W temporarily holds a release share. W makes its own local decision after receiving fresh, authenticated A and B votes. W must be independently controlled for its vote to represent independent authority. A service, a device or a separate trusted execution domain may implement W. Running W on the same host as A or B is a demonstration with one shared failure domain.

The profile is a protocol between libraries. It has no application, account provider or discovery service. Its only transport dependency is reliable ordered delivery of complete [QGP/1 frames](../base/SPEC.md) on three connections. The profile uses no quantum hardware. The separate physics experiment is not an entropy source, authentication step or hardware claim for this protocol.

In this document MUST denotes a conformance requirement within this experimental profile. The principals must have pinned, distinct, authenticated ML-DSA-65 public keys before starting. Check authorization, key freshness and revocation externally. The host MUST establish the intended roles and current transaction through trusted local policy. Possession of a signing key alone does not identify a person.

## 2. Inputs and notation

All quoted strings in the formulas are literal ASCII without a terminator. Concatenation is denoted by ||. Integers are unsigned, most significant octet first. H is SHA-256. A public key occupies 1,952 raw bytes. Generate independent random octets using an operating-system cryptographic random generator. The initiator supplies a fresh 32-byte public transaction identifier T to all roles. The application can carry T as routing metadata. Substitution causes channel context disagreement. Never reuse an operation, a live endpoint or the identifier. A ledger for cross-session business deduplication belongs to the host.

```text
P        = "QGL1"
R        = H(P || "/pins" || pkA || pkB || pkW)
context  = P || pair || R || T
pair     = "AB", "AW" or "BW"
```

Open three fresh QGP/1 sessions. The first letter of each pair is the initiator. Each session exchanges M1, M2, M3, M4 and enforces the underlying transcript, key confirmation, record and failure rules. Each role MUST reach the open state on both of its links before processing its application steps. Use the same roster for all three pairs. No fallback or implicit enrollment is permitted.

## 3. Object creation and custody

For this small-object profile the plaintext length n is between 1 and 16,000 octets inclusive. A draws K, U and V independently, each 32 bytes, plus a fresh 12-byte nonce N.

```text
S      = K XOR U XOR V
header = P || T || R || N || uint32(n)
E      = header || AES-256-GCM(K, N, plaintext, AAD=header)
D      = H(E)
```

The 84-byte header precedes n ciphertext bytes and the 16-byte GCM tag. A uses K for exactly one encryption. Offer V to B, deposit S with W and retain U until A approves. K, U, V, S, plaintext, approval tickets and live session objects must not go into logs or persistent retry buffers. Drop temporary values as soon as possible. No proof of secure deletion exists for the reference runtimes. The sender initially knows the entire plaintext and key. This design cannot prevent that sender from saving them.

For the bare XOR sharing construction, any two of U, V, S have the same distribution for every fixed K. For example, fixing U,V leaves one compatible S for each possible K. Once the encrypted envelope is supplied, content protection also depends on the cipher, message properties and endpoint assumptions. This statement does not give information-theoretic secrecy for the complete transcript.

## 4. Message sequence

Each row is one authenticated QGP record. The QGP plaintext is P || uint8(step) || D || suffix. Encode the step number as a single byte. D occupies 32 bytes. The base plaintext header occupies 37 bytes. All Q values are the same fresh 32-byte challenge, sampled by W after matching the join to the deposit. A dash in the suffix column means no bytes. The final flag is the authenticated QGP direction-closing flag.

| Step | From | To | Suffix | Plaintext bytes | Final |
|---:|:---:|:---:|---|---:|:---:|
| 1 | A | B | V then E | 169 + n | No |
| 2 | A | W | S | 69 | No |
| 3 | B | W | — | 37 | No |
| 4 | W | A | Q | 69 | No |
| 5 | W | B | Q | 69 | No |
| 6 | A | W | Q | 69 | Yes |
| 7 | A | B | Q then U | 101 | Yes |
| 8 | B | W | Q | 69 | Yes |
| 9 | W | A | Q | 69 | Yes |
| 10 | W | B | Q then S | 101 | Yes |
| 11 | B | A | Q | 69 | Yes |

Each role follows its projection of the table. The order of independent legs is local. For example, B can emit its join before W has received the deposit. A transport adapter MUST buffer bounded, validly framed future arrivals for the appropriate next receive operation or abort. Calling the library on the wrong step terminates the transaction. The supplied drivers serialize the entire table for clarity.

The recipient validates the envelope header, roster, T, explicit length and digest. W compares both values of D before creating Q. Every later record must match the fixed D and, from step 4, Q. Validate the direction, step, exact length, final flag and channel. Both ends must have authenticated closure on both links before local completion.

## 5. Local authority and release

Before step 6 A, before step 8 B and before step 9 W must authorize the exact operation. The local review ticket is 141 bytes.

```text
P || "/approve" || ASCII(role) || R || T || D || Q
```

A host retrieves the ticket through review(), checks it against its intended identities, object, local policy and operator decision, then passes that exact value to approve(). These are local API calls only. Denial calls abort(). The ticket is a binding value, never a bearer credential. A production integration would need to display or otherwise validate trustworthy object context. W sees a digest and cannot inspect the content. The synthetic harness makes scripted decisions and MUST remain inaccessible to network peers.

After W accepts both votes, its own local approval gates steps 9 and 10. Step 9 records the decision. It does not acknowledge delivery. W drops its share after producing the single grant. A failed send is terminal. After validating step 10, B reconstructs K from U, V, S and verifies the entire AES-GCM envelope. B stages the result, closes its return direction with step 11 and only then exposes one local take(). A transport must send the receipt before the host consumes the object. Step 11 reports local verification, without guaranteeing durable storage or receipt by A. A malicious recipient already has the inputs to decrypt at step 10.

A disconnect after transmission may leave a peer uncertain about delivery. There is no distributed atomic commit. No retry may reuse a live key, QGP frame, challenge, release share, endpoint or T. Start a new operation with new objects and fresh randomness after failure.

## 6. Failure, deadlines and limits

The default role lifetime is 60 seconds with a configurable positive maximum of 300 seconds, starting at local creation. Check a trusted monotonic clock before and after each public protocol call. An observed regression or expiry rejects the operation. Clocks across roles need not agree. An idle endpoint does not self-wake. The host must enforce a timer, cancel on suspend or restore and call abort() on all locally available roles on expiry or failure. A deadline cannot revoke an already transmitted grant. Neither the Python nor JavaScript reference promises disposal of every physical copy.

Use one serialized call stream per endpoint. Overlapping protocol work is refused without disturbing the first call. Serialize shutdown with that call. A protocol error destroys pending local state. A caller must discard unsent output, close the links, and avoid sending differentiated diagnostics. Limit concurrent handshakes, storage, retries and idle time. Protect the outer transport as required by QGP/1. Neither API can attest the origin of the calling program.

The three handshakes total 27,930 bytes. Eleven record overheads total 858 bytes. Application metadata, shares, envelope header and tag add 891 bytes. Total QGP traffic is n + 29,679 bytes, before T distribution, framing, transport, trust setup and retransmission. The in-band payload cannot exceed 16,000 bytes. Section 8 defines a separate, optional storage format.

## 7. Implementations and interoperability

- [Python](../python/live.py) and [JavaScript](../js/live.mjs) implement all three roles. Their handshakes use the original QGP/1 0.1.0 implementations.
- [Public fixture](../tests/vector.json) includes all synthetic key material needed to check the application encoding. Reusing these inputs for other objects is forbidden. Verify the values in both languages with tests/vector.py and tests/vector.mjs.
- [Test harness](../tests/interop.mjs) uses loopback test fixtures and trusted process messages. Keep its automation controls separate from the wire API.
- Read [security limits](SECURITY.md) before considering any extension.

## 8. Optional detached object format

A host can protect one in-memory binary object of 1 through 67,108,864 bytes (64 MiB) with a 68-byte QGL1 payload. This supplementary format is independent of the physics study. Agree on the mode, purpose, identities and transaction through trusted local policy before opening the channels. Use dedicated role keys for this mode, or enforce an authenticated external binding between mode and T. Never infer the mode from a prefix of arbitrary user content.

A draws a fresh random 32-byte object key J and an independent 12-byte nonce L for a single encryption. Use the same byte order and H as in Section 2. The GCM tag is 16 bytes appended to the ciphertext.

```text
m        = length(data)
prefix   = "QGB1" || L || uint32(m)
blob     = prefix || AES-256-GCM(J, L, data, AAD=prefix)
capsule  = "QGK1" || H(blob) || J
```

**Only the blob may travel through untrusted storage.** It reveals the object length. A MUST treat the capsule as a secret, use it as the plaintext input to Section 3, then drop unneeded copies of the input, capsule and J. Never expose a capsule in a URL, log, access token or side channel. The storage locator and authorization context are host responsibilities. Use a fresh blob and capsule for each operation. In-band traffic is 29,747 bytes plus the separately transported m + 36 bytes, excluding host framing and setup.

B obtains the capsule by the normal approved release. B MUST enforce bounds before buffering, require 68 capsule bytes, check both magic values, verify the 20-byte prefix and exact blob size m + 36, compare H(blob) with the capsule digest, then verify the GCM tag using J, L and the exact prefix as associated data. Reject on any failure and release plaintext only after authentication. The receipt at step 11 covers the capsule. It says nothing about blob availability, decryption or storage. Neither grant expiry nor deletion by W can revoke a copied capsule.

[Python](../python/detached.py) returns a capsule and blob pair from pack(data). [JavaScript](../js/detached.mjs) resolves pack(data) to an object with capsule and blob fields. Both implement unpack(capsule, blob). Callers must bound memory and clear sensitive temporary values where feasible. This API has no streaming, file traversal, persistence or network service. The [supplementary fixtures](../evidence/detached.json) use scripted local QGL1 roles.
