# What happens when a role is retired?

**Quantum Ghost Live · QGL2 research supplement · 12 December 2026**

Francisco Angulo de Lafuente · [ORCID](https://orcid.org/0009-0001-1634-7063) · [MIT](../LICENSE)

**A participant can still act after the authority signs a retirement notice and before the role receives it.** In the repeat series’ separate delayed trial, the controller held back a signed notice for witness 3. That witness answered a valid request more than 100 ms after the authority began signing its decision. After the notice arrived and the local policy recorded it, a separate instance refused the same handshake input. The median time to confirm denial by all five processes was **182.956 ms in the initial series and 189.326 ms in the repeat**. Each series included 40 ordinary trials. Both medians exclude the delay controls.

**Research use only.** Use synthetic inputs. These experiments test protocol behavior under specified assumptions. They provide no production certification, independent audit, or guarantee of immediate revocation.

[Reproduce locally](README.md) · [Read the wire contract](../SPEC.md) · [Check the original study](../quorum/REPORT.md) · [Inspect archived measurements](results/)

## What changed

| Question | Observation | Boundary |
|---|---|---|
| Can a different implementation receive an object? | A Go recipient matched all 36 expected digests across local and two-machine trials. All 48 negative cases stopped at the intended step. | This project developed the recipient with access to the prior code. A blind external implementation remains open. |
| Can a release be linked to all seven handshakes? | One symbolic transaction satisfied three correspondence queries and two secrecy queries. Five weakened variants failed their targeted queries. | One fixed pair, ideal primitives, trusted coordination and honest parties. |
| Can we reduce traffic? | The opt-in format generated 104,888 bytes instead of 239,288, a 56.17% reduction. | Still expensive for small objects. The schedule can reveal message type. |
| Can old enrollments be retired? | A signed cutoff prevented pending use and stale reinstall in five local processes. | Delivery and trusted storage remain dependencies. The Go transport experiment uses static test pins. |
| Can hardware prevent copying? | A copy of a live software credential signed successfully. A fresh public key rejected its signature. | The provider probe failed before enumeration. Hardware custody remains untested. |

## One host, five retirement checks

The [authority experiment](revocation.py) issues a fresh signed roster for each trial, then signs an inclusive cutoff one epoch higher. In each of five Windows processes, the [policy](gate.py) verifies the issuer and persists the new floor to its own SQLite file with full synchronization. Each role first demonstrates a successful handshake operation. A second instance holds a valid pending call. After the cutoff that call must fail and the role must enter its terminal state. The worker closes and reopens its database, checks the floor, rejects the original signed roster and refuses to create another party. This is orderly reopening in the same process. Power loss, disk snapshots and simultaneous writers were outside the experiment.

| Decision to all five confirmations | Milliseconds |
|---|---:|
| Median, 40 trials | 182.956 |
| Empirical p95, 38th sorted observation | 256.566 |
| Maximum | 269.974 |
| Separate delayed trial | 241.208 |

A single monotonic host clock measures elapsed time from just before signing to receipt of the last acknowledgment. It includes local pipe scheduling, signature verification, database commits and the pending-call checks. The reopening tests follow each role's acknowledgment. There were 200 successful prechecks, 200 expected pending-call refusals and 200 reopening checks in the 40 ordinary trials. The 41st trial intentionally delayed one role. It received the notice at 102.108 ms and confirmed local denial at 241.015 ms. These values depend on storage, scheduling and load. They describe a local policy experiment, with no bound on network delivery or on a decision already returned to a caller.

A [second 40-trial series](results/repeat.json) repeated the experiment with additional timestamps. Its median was 189.326 ms and its empirical p95 was 301.339 ms. Its separate delay control used three party instances per delayed role, one precheck, one new probe and one pending instance. At epoch 81, signing finished at 0.282 ms. The controller deliberately waited 100 ms and requested a probe before sending the signed notice to witness 3. The witness began the probe at 101.155 ms and returned its response at 101.784 ms. Only then did the controller dispatch the notice. This tests a delay before dispatch. It does not measure network transit time. The witness received the cutoff at 102.003 ms, completed the commit at 314.376 ms and confirmed refusal on the pending instance at 314.405 ms. The controller received all acknowledgments by 314.537 ms. These are elapsed times since the retirement decision. The two series remain separate. Only the second includes intermediate commit and probe timestamps.

A separate control let the signed lease expire without delivering a notice. The next local check denied use. A shorter lease limits stale use only with trustworthy time and a host that enforces expiry. An operator can also lose availability if renewal is delayed. See the [complete timings and 12 controls](results/revocation.json).

### Retirement rule

For an authority dedicated to one enrollment domain, sign the concatenation of ASCII `QGL2/retire-through` and an unsigned 32-bit big-endian cutoff using pure ML-DSA-65. A valid notice retires **every** epoch up to the cutoff. A cutoff equal to the current enrollment epoch disables the active roster immediately on processing. Repeating that cutoff leaves the role inactive. The repeat experiment tested equal retirement twice, database reopening and rejection of the old signed enrollment. Reject older cutoffs. Activation requires a signed [directory record](../quorum/directory.py) with a strictly higher epoch and unexpired Unix time. After a restart the role starts inactive and requires a newer enrollment. Provisioning an empty store is a separate trusted act. The only persisted policy fields are an issuer fingerprint, a row identifier and the highest accepted epoch.

The epoch space ends at **4,294,967,295**. A signed cutoff at that value permanently closes the local domain. Never reset the store, wrap the counter or accept an older epoch. Stop operations. Continuing requires a separately authenticated bootstrap with a new dedicated authority, fresh role keys, a distinct protected store and independently verified pins at every peer. Preserve the old domain's terminal floor and disable trust in the old issuer. The [boundary test](boundary.py) reopened the exhausted store, rejected wraparound, and checked a new isolated fixture against the old authority. It also [confirmed](results/boundary.json) that an issuer could authorize the same key again at a higher epoch before exhaustion. This tests local semantics. Coordinated migration remains an operational procedure outside this implementation.

Use one serialized owner per store. A storage error during advancement stops use. The SQLite file requires external integrity and rollback protection. An issuer can authorize an old key again at a later epoch. After a compromise, replace exposed credentials and authenticate the new pins independently. The experiment did this with new software credentials. It did not integrate revocation into the Go, browser or JavaScript adapters.

## Two machines and a third language

A Windows coordinator ran four Python protocol processes for A and witnesses 1, 2 and 3. Five other Windows processes each held a distinct one-use approval key. A Go process played recipient B, first locally and then on Debian GNU/Linux 13 x86-64 over a preconfigured SSH connection. Only the Linux executable was staged remotely. Each invocation generated fresh transport credentials. The harness relayed frames and test metadata, including an expected encrypted-envelope digest for intent checks. It compared B's returned SHA-256 digest with a separately generated expected value. B receives the hash of the encrypted envelope for intent verification. The expected plaintext digest stays at the driver. B decrypts the envelope, checks its padding and hashes the recovered payload. In a separate [negative control](digest_control.py) a disposable Go build flipped one recovered byte immediately before hashing. The driver [detected the mismatch in both formats](results/digest.json). The coordinator and all five approval processes share one administrative domain. The software simulates consent. It offers no physical separation of approval custody.

[Go channel](recipient/channel.go) · [Go recipient](recipient/main.go) · [Driver](interop.py) · [Local observations](results/local.json) · [Two-host observations](results/remote.json)

| Recipient placement | Wire format | Matched | Refused as expected | Median over nine matches |
|---|---|---:|---:|---:|
| Windows | QGL2 | 9/9 | 12/12 | 40.092 ms |
| Windows | fixed128 | 9/9 | 12/12 | 34.903 ms |
| Debian | QGL2 | 9/9 | 12/12 | 48.150 ms |
| Debian | fixed128 | 9/9 | 12/12 | 46.992 ms |

Pair 12 denotes witnesses 1 and 2. Pairs 13 and 23 select witnesses 1 and 3, or 2 and 3. Each row crosses all three pairs with 1, 1,063 and 4,092 bytes. Each negative case uses pair 12 and a 31-byte object where it reaches the offer. Cases cover a changed handshake, manifest, expected encrypted-envelope digest, request length, ticket, approval signature, duplicate grant, missing grant, repeated release, unrelated approval key, mismatched wire profile and conflicting consent. In the intent case, B rejects the altered envelope digest during collection. The twelve refusals include signer policy and lifecycle controls. The repeated-release case first succeeds. The test stops at the specified rejection stage.

The clock covers the handshake loop through receipt of the result, including test IPC. It excludes process startup, SSH establishment, initial pin setup and shutdown. Timing order was fixed, the samples are small and software approvals are automatic. No statistical speedup is inferred. The older 76.888 ms median came from a [different harness](../quorum/REPORT.md).

The new Go code uses [Go ML-KEM](https://pkg.go.dev/crypto/mlkem) and [CIRCL ML-DSA-65](https://pkg.go.dev/github.com/cloudflare/circl/sign/mldsa/mldsa65). Test pins use epoch 1. The driver owns the trusted control channel. The binary accepts line-oriented lab commands on standard input and has no network listener. Never expose the harness as a service.

## The cost of the seven handshakes

![Measured cumulative generated bytes for the same 49 messages](traffic.png)

Each handshake contributes 9,374 bytes. Seven contribute 65,618. The optional [fixed128 schedule](compact.py) changes application padding only and appends the ASCII suffix `/fixed128` to each channel context before hashing. Both participants have to opt in locally. A mismatch aborts at the handshake. No retry with a different format occurs.

| Generated record | Count | Padded plaintext bytes per record |
|---|---:|---:|
| Request and witness acknowledgments to A | 4 | 128 |
| Envelope to B | 1 | 4,224 |
| Deposits, tickets to B and pair proposal | 7 | 256 |
| Approval messages and grants | 9 | 3,456 |

Every record adds 78 bytes. The 21 records contribute 39,270 bytes in the new profile. Of 104,888 generated protocol bytes, 97,820 were routed to intended peers. The original totals were 239,288 and 222,748. Each run withheld the two approval packets for the unselected witness. These counts exclude control messages, JSON, base64, SSH and lower-layer overhead. They are protocol accounting, independent of packet capture. The [plot script](traffic.py) uses the recorded packet lengths.

The generated length sequence matched across the tested object sizes and pairs. Which witness receives a message varies by pair. Packet size now distinguishes more stages. Timing, routing, aborted exchanges, public metadata and the participating endpoints can reveal information. Even the compact format generates over 25 bytes per input byte at maximum capacity. It remains experimental.

## What ProVerif checked

The [composed model](composed.pv) contains seven parallel, signed four-flight handshakes on a public adversarial network. A private completion channel delivers the initiators' accepted session values to a trusted coordinator. It hashes seven transcript identifiers into the release scope. A single transaction with pair 12 binds the challenge, envelope digest and three ticket hashes. The receiver reconstructs an ideal key from four factors and opens the envelope before recording release.

| ProVerif 2.05 query | Intact model | Change that falsified it |
|---|---|---|
| Accepted link implies matching responder finish with matching key | True | Omit the final MAC check |
| Release implies all seven matching initiator accepts | True | Let a public message supply the A–3 completion |
| Release implies votes by A, B, 1 and 2 on the same statement | True | Omit both witnesses' B-signature checks |
| Payload remains unknown to the network | True | Publish the content key |
| All three wrapping keys remain unknown to the network | True | Publish one wrapping key |

The query that release is unreachable was **false**, demonstrating an executable release trace. Each modified model targeted one property. See [the exact ProVerif results](results/symbolic.json) and [mutation generator](symbolic.py). The original separate models remain available in [the quorum study](../quorum/README.md).

The [symbolic verifier](https://bblanche.gitlabpages.inria.fr/proverif/) reasons about the written model. The collector supplies consistent channel state by assumption. Approvals use independent public prompts. The third ticket is present, with no alternate pair selection. A single ideal KEM stands in for the hybrid and an ideal constructor replaces the XOR sharing algebra. The model omits serialization, concurrent transactions, corruption, memory, enrollment, timing and revocation. It cannot certify the implementation, the combiner or sustained compromise recovery. Actual sharing algebra has a [separate finite check](../quorum/verify.py).

## Observations and remaining work

- **Availability.** All three witnesses must finish preparation. Only then can A and B complete release with a selected pair. Loss of one selected member after commitment requires a new transaction. Both hybrid components must execute. A component error stops the operation. The stronger conjecture about confidentiality if a primitive is broken remains outside this model. See [NIST guidance on KEMs](https://csrc.nist.gov/pubs/sp/800/227/final).
- **Custody.** The [read-only Windows probe](platform.ps1) received [0x80090030](platform.json) opening the Microsoft Platform Crypto Provider. Enumeration did not run. No key was created, loaded or used by the probe. Its result leaves hardware capability unknown. See Microsoft's [provider](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptopenstorageprovider) and [enumeration](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptenumalgorithms) APIs. A future test needs separately operated devices, non-exportable signing, attestation, enforced approval intent and recovery drills.
- **Exposure.** A can keep its input. B can copy a permitted output. The mask is shared among witnesses and each witness makes its own temporary wrapping key. Long-term credential copies remain usable until the enforcing party retires or replaces the corresponding key. Fresh channels in a later operation cannot clean a compromised host. See the [Double Ratchet specification](https://signal.org/docs/specifications/doubleratchet/) for the distinction between symmetric updates and fresh secret input.
- **External validation.** Have a separate team implement a role from the [contract](../SPEC.md) without seeing the source. Repeat the matrix with separate administrators, a hardware-backed signing policy and delayed or lost revocation delivery across machines. Publish failures as well as successes. No independent adoption, review or security certification is claimed.
