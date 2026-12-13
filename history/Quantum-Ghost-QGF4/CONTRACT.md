# QGF4 strict delivery contract

Francisco Angulo de Lafuente · MIT · Experimental host profile over QG22

## Boundary

The fixed wire protocol is [QG22](control/Quantum-Ghost-2/CONTRACT.md). QGF4 adds a signed application context and a local state machine. Set the profile through trusted configuration on both ends. Never infer it from untrusted peer input. Ordinary QG22 enrollment treats the intent as opaque. An endpoint using only QG22 cannot independently tell whether the host has enforced QGF4. Applications must authenticate and agree on the context out of band. There is no downgrade path, single-store option, file-wide permit, remote interface, or change to the separate observer protocol in this profile.

The lab is a trusted host and is the reference computing both endpoint chains, enrolling temporary keys and routing messages. It supplies the operator, issuer, consent function, audience binding, paths, clock, monitor and two file-level databases. In addition, it needs one page ledger plus a journal for A, B and each locally available witness. A two-witness lab uses seven databases and a three-witness lab uses eight. Only the two chosen witness identities enroll in a transaction. These functions are trusted application interfaces. Neither an identity provider nor independent online administrative domains have been implemented. The host checks a 32-byte audience identifier. The deployer would need to authenticate its association with the intended recipient. A malicious host can bypass these checks.

## 1. Canonical encoding

Use SHA-256 for D, SHA-384 for H, literal ASCII domains, raw bytes and concatenation ||. Unsigned integers are big-endian. The binding is fixed length except for the final authorized pair list. Restrict size to 1 through 4092 × (2^32 − 1) bytes. Expiry is an exclusive Unix time in seconds, positive and below 2^62. Use a fresh stable unpredictable 32-byte request token supplied by an authenticated application and keep it across retries. A new token is a new request. Pairs form a nonempty subsequence of (12, 13, 23), each represented by two ASCII digits. Each must be allowed locally. The configured audience must match. Versions other than QGF4 fail. Reject noncanonical or inconsistent encodings.

~~~text
count      = ceil(size / 4092)
file       = D("QGF4/file" || "QG22" || token32 || audience32 || H(plaintext)
               || u64(size) || u64(expiry) || u8(number_of_pairs) || pairs)
owner      = fresh32
stream     = D("QGF4/stream" || file || owner)
previous   = zero32
nonce[i]   = D("QG22/chunk" || stream || u32(count) || u32(i) || previous)
pageToken  = D("QGF4/page" || file || u32(i) || nonce[i])
request    = D("QG22/request" || pageToken || audience32 || D(page) || pairs)
anchor     = D("QG22/authority" || issuer_public || operator_public)
lease      = D("QG22/attempt" || anchor || request || u64(sequence) || pair || fresh32)
intent     = D("QGF4/strict" || D("QG22/stream" || nonce[i]) || request || lease)
previous   = D("QG22/chain" || nonce[i] || release_statement)
~~~

The request ledger begins its sequence at one. Use the same stream nonce for the current page and both chains. An enrollment consumes one epoch for every attempt, including each replacement. The 32-bit epoch cannot wrap. For a starting epoch e, the number of pages plus retries must fit within 2^32 − 1 − e. The file encoding bound does not guarantee capacity. The consent callback receives the file specification, zero-based index, stream nonce, signed seats, domain, lease and statement. Decision.page holds the complete request digest. Decision.digest is the offer digest. Neither field is the raw D(page). The host supplies the consent logic and must validate the trusted file descriptor. Every new attempt changes the lease, signed enrollment, domain, ephemeral keys, transcript and permit. Both parties must commit matching final statements before advancing. The [public fixture](vectors/context.json) uses known synthetic owner, leases and release statements for two pages. It exercises canonical encoding only.

## 2. Authority and state transitions

~~~text
claim left → claim right → active(0, zero32)
for each page:
    reserve the approved pair and attempt in the QG22 ledger
    sign enrollment containing the new intent
    prepare all five live links and a separate object exchange
    require a fresh consent callback and a signed permit
    require A, B and first witness approval
    fence the QG22 request, then the left and right file rows
    require the second witness approval
    verify, decrypt, verify again and advance both endpoint chains
    mark the page finished and both rows active at the next index
check the whole stream, stage privately, commit both rows, publish once
~~~

Each file store has a distinct side identifier and the same authority anchor. A unique token insert binds the digest, random owner, phase, index and chain. Every subsequent transfer transition compares the exact expected values. Trusted administrative cancellation deliberately operates across owners by token, subject to phase, and can install a tombstone before the token has an owner. Restrict this interface to an authenticated operator. Writes are separate durable SQLite transactions, ordered left then right. Either refusal, interruption or unavailable database blocks the attempt. There is no atomic commit across databases or automatic repair. An interrupted or refused request can remain permanently reserved. These records must never be purged while the token can still be replayed. A failed operation requires explicit administrative assessment.

The scheduler draws uniformly from the intersection of live and authorized pairs that are still eligible. Only a trusted local membership reading at the prepared, voted or first-grant checkpoint can cause replacement. The replacement needs fresh consent and a different signed pair. Never reuse grants. The page ledger is fenced before requesting the last grant. No automatic replacement is permitted beyond that point. A crash, ambiguous reply, invalid input or denial cannot trigger a weaker profile.

The active transaction checks the absolute deadline and a monotonic budget at host checkpoints. Each of the four additional host permit-limit checks first goes through the same monotonic and wall-clock tests. A wall-clock sample below the previous guarded wall-clock observation fails the request. The monotonic source is compared with a fixed deadline. The OS is assumed to supply nondecreasing monotonic readings. An artificial decrease in that source on its own is not detected. This is a sampled check. It cannot detect time changes between samples, and the legacy role implementations also read their clocks independently. QG22 role leases and permits retain their own checks. An individual Store.stop records a token stop in only one store, even before a claim. Restoring that one store can erase a local pre-claim stop. A trusted operator on the thread that owns the database connections uses Guard.cancel instead. SQLite handles are thread-affine. Calling this method on a different thread can return false with no recorded stop. For a concurrent cancellation capture Cancellation.from_guard(guard) on the owner thread and call the resulting object's cancel method from an authorized administrative worker. It opens fresh, independently checked connections there. Never expose the addresses, tokens or administrative interface to an untrusted caller. It attempts both stores and returns true only after both confirm revocation. A false result can mean a partial stop. Do not treat it as either complete authorization or complete revocation. A conflicting operation or database failure requires an administrative check. A cancellation noticed before release blocks further progress. A concurrent cancellation can race with a checked operation, so a recipient may have opened a page before the next check. Revocation does not erase it. No successful cancellation is guaranteed after that store has committed. After private staging has been flushed, synchronized and closed, advance both rows to committed, recheck both records, then recheck the clocks immediately before dispatching the no-replace hard link. The file deadline governs admission of that dispatch. The OS may complete it later. The clock read and the kernel call cannot be atomic. Individual QG22 permits govern individual releases. File existence, disk errors or a crash can still prevent publication. Conversely, an unlink error after successful linking can return an exception with both records committed and two names for the same plaintext. An exception is an ambiguous outcome. Check both records and both directory entries privately before any administrative decision. Never retry automatically. The system favors refusal over ambiguous re-delivery.

### Restart assumptions

Reopening a connection with the current authority anchor allows inspection of durable rows. A new synthetic Lab starts at epoch zero with unrelated random issuer and operator keys. Opening existing records with that new anchor must fail. After a real process or machine loss an operator would need the original authenticated authority material, matching roster identities, trustworthy time, protected stores and the latest monotonic epoch floor. QGF4 does not provide key recovery, epoch recovery or a restartable service. Crash tests use only the saved public anchor to inspect the two records and page ledger and check that another claim is refused. They do not reconstruct lost credentials or restart a delivery.

## 3. File integrity and scope

The application pins expected bytes by SHA-384. A private scratch index holds HMAC-SHA384 under a fresh random 32-byte key over u32(index) || exact page. Check that HMAC once when loading each page. Retain the same immutable bytes across any replacement attempts for that page. Changes to bytes on disk after that read do not alter the retained page. A changed future page fails its own check. Temporary approved pages use AES-256-GCM under a fresh scratch key with u96(index) as the 12-byte big-endian nonce. The stream identifier alone supplies the associated data. Recheck all tags, lengths, both chains, digests and EOF. Private plaintext staging exists during the final pass. An abrupt exit after synchronization and before linking can leave a named .qg-stage-* file containing the entire plaintext even when the final name is absent. The directory must be protected throughout creation, staging, restart, backup and recovery. No automatic cleanup or safe release may be inferred after a crash. Publish via a no-overwrite hard link after flush and file synchronization. There is no guarantee of secure erasure or post-crash directory durability.

The inherited suite uses ML-KEM-768, HQC-192, X25519, ML-DSA-65 and SLH-DSA-SHA2-192f. The authorized identity namespace has three witness positions. Only two positions need to be provisioned locally for a particular operation. Only the selected pair participates in each transaction. One synthetic consent decision permits four distinct dual signatures on success. A received page can be copied. The sender knows the plaintext and G before the decision. There is no physical identity, trusted hardware, external anti-rollback mechanism or proof against compromised endpoints. Treat the two files as separate logical records on one host. Restoring both file claims can allow reauthorization, even if they are restored at different times. This also applies to a fully recorded stop. Keep the older seven-link engine for policies requiring all three preparatory witnesses.

## 4. Metrics

The unicast counter budgets the recorded QG22 frames and the full planned fan-out of generated attachments. This is serialized application accounting. A receiver need not read all assigned copies. In an attempt abandoned after the first grant, the two encrypted approval copies allocated for slot 2 are counted even though that witness did not resolve them, a difference of 78,002 bytes in planned approval delivery. Single-copy bytes count each publication once. The control counter includes each attempted enrollment and every permit that was issued, including abandoned attempts. One replacement after a first grant counts two sets of controls (188,362 bytes). Two successive replacements can consume all three authorized pairs, with three consents and 282,543 control bytes for one page. The file intent is carried as a fixed 32-byte enrollment field. Counts exclude out-of-band policy transfer, database I/O, network headers, retries outside the harness and real identity verification. They cannot establish bandwidth of an operational deployment.
