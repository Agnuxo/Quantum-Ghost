# Can a copied approval key release an object?

**Quantum Ghost Live · QGC1 research profile · 13 December 2026**

Francisco Angulo de Lafuente · [ORCID](https://orcid.org/0009-0001-1634-7063) · [MIT](../LICENSE)

**A copied primary credential could still produce a valid signature.** The extra custodian refused to sign without the policy authority's permission. When that permission was present and the custodian cooperated, the copy successfully participated in a release. The system tests authorization. It cannot determine which person used a copied secret.

[Experimental plan](PLAN.md) · [Wire and trust contract](CONTRACT.md) · [Reproduction](README.md) · [Raw records](results/)

## Decision

The new profile provides a reproducible defense against a single copied approval credential under a specific trust model. It also demonstrates recovery after excluding old credentials. **It remains an experimental protocol for synthetic data.** The tests do not establish non-exportable hardware custody, separate organizations, or recovery while an adversary retains control of the current actors.

We wrote the local plan before the implementation trials. Its SHA-256 digest is `9d762aa8416f541a8d72343941591f94b73aceab872249fa5ba6450ddd5977c4`. No independent timestamp is available. The optional browser experiment and additional model variants were exploratory.

## Two signatures at the receiving peer

Each role has a transport key, a primary vote key and a second approval key. An enrollment issuer authenticates all fifteen public keys and a distinct policy authority authorizes one transaction statement. A Go custodian recomputes that statement, verifies the permit and the primary vote, and signs a commitment to the primary signature. The encrypted approval carries both signatures. The consuming Python role checks both. A compromised primary alone cannot produce a missing second signature under the stated assumptions.

The sender A, recipient B and all three witnesses first complete preparation. The selected pair then acts alongside A and B. Pair 12 means witnesses 1 and 2, with pairs 13 and 23 defined analogously. A failed operation requires a fresh session. The three-role sharing concept, seven channels and two-of-three release threshold are preserved. QGC1 is an opt-in format with separate channel contexts. No fallback is negotiated.

| Test using disposable credentials | Recorded outcome |
|---|---|
| No valid permit with a copied primary key | Custodian A refused |
| Active copy with the authorized permit and cooperating custodian | Object released |
| Missing or corrupted second signature after valid signing | 10/10 peer refusals, two alterations per signing role. B refused eight times and witness 1 twice |
| Changed context, deadline, expired authorization, nonselected signer and other authorization checks | 11/11 custodian refusals, including the copied-key case |
| Previously enrolled key offered in a new signed roster | 30/30 denied, same and changed positions across all 15 keys |
| Retirement while an approval callback was running | Sender returned no approved frame |
| Retirement after two valid grants arrived | B refused to return plaintext |

The [controls](controls.py) change the inner signature before authenticated record sealing. This tests consuming peers independently of a transmission error. [Results](results/controls.json) include the explicit success with a copied key. The permit and second signatures are authorization controls. If all relevant trust anchors continue to approve, a recipient sees the same verification inputs whether the primary key was used by its original owner or a copy.

## What ran on each machine

All five Python protocol parties, primary keys, enrollment and policy authority fixtures, and five local SQLite stores ran on Windows. The second signatures came from five separate Go processes. Those processes ran on Windows for one series and on Debian 13 x86-64 over authenticated SSH for another. Remote processes used restricted user services with no new privileges, a read-only system view, private temporary space and restricted socket families. Both systems shared an administrator. The Go custodians were remote in the second series. The [earlier study](../assurance/REPORT.md) placed a Go recipient on Debian instead.

| Series | Matched objects | Repeated A signing refused | Repeated release refused | New deliveries after retirement trials |
|---|---:|---:|---:|---:|
| [Local](results/local.json) | 9/9 | 9/9 | 9/9 | 3/3 |
| [Two machines](results/remote.json) | 9/9 | 9/9 | 9/9 | 3/3 |

Each primary matrix crossed three witness pairs with 1, 1,063 and 4,092 bytes. The driver compared recovered bytes directly and recorded SHA-256 digests. It then gave the identical two encrypted grants back to the same recipient after success. All 18 repeat deliveries were refused. An earlier test supplied an empty grant set. We excluded that weaker test from the replay claim and retained the [initial local](results/initial-local.json) and [initial two-machine](results/initial-remote.json) observations separately. The additional three deliveries in each series used a fresh enrollment per pair with 4,092 bytes. Counts are scheduled trials with repeatable inputs, not independent samples of field reliability.

Each successful transaction generated **134,840 protocol bytes**. Seven handshakes contribute 65,618. Four 128-byte records, one 4,224-byte record, seven 256-byte records and nine 6,784-byte records, each with 78 bytes overhead, contribute 69,222. The lab routed 121,116 bytes after withholding two unused packets. These counts exclude enrollment, the separate consent exchanges, test control pipes, SSH and network framing. The previous single-approval fixed128 experiment generated 104,888 bytes. The additional record space costs 29,952 bytes. Message type, chosen routes, timing and failures can still disclose metadata.

## Correction and final replication

The table above and the retirement table below record the identical-grant series, before the final expiry correction. The signing retry in each of those matrix cases targets A. During internal review we found that the Go custodian accepted an expiry of 2^62 seconds while the Python constructor rejected it. A signed fixture reproduced that discrepancy. We changed the Go upper comparison to be exclusive. The [boundary run](results/boundaries.json) accepted 2^62 − 1 and rejected both 2^62 and 2^62 + 1 in both implementations. Three additional transactions tested repeated requests to all four acting custodians in each pair. The three A, three B and two per witness retries all failed.

The corrected build repeated the entire local and two-machine series. [Final local](results/final-local.json) and [final two-machine](results/final-remote.json) records show the same invariant outcomes. They include separate timing observations. We keep these replication data separate from the originally reported timings. The [platform record](results/platform.json) gives the corrected binary digest observed separately on the remote host. The remote trial JSON does not contain a binary identifier. Attribution to that build relies on the operator's hash checks before and after the run. There is no remote attestation.

## When does retirement take effect?

The timer starts just before the authority signs an inclusive cutoff for the current epoch. It stops after five local journal commits and five remote or local custodian acknowledgments. The control path verifies each acknowledgment against the digest of the signed notice over a trusted pipe. No independent hardware signs these acknowledgments. Key generation, process startup, SSH establishment, enrollment, the prior application steps, subsequent rejection tests and database reopening are outside the interval.

| Thirty ordinary trials per series | Median | Empirical p95 | Maximum |
|---|---:|---:|---:|
| Local | 3.033 ms | 4.043 ms | 4.766 ms |
| Two machines | 3.046 ms | 3.477 ms | 3.568 ms |

These measurements come from the repeat with identical grants. The initial local and two-machine medians were 2.942 and 3.066 ms respectively. The p95 is observation 29 in each sorted set. The stored epoch was already equal to the cutoff. The local update sets the same floor and disables the in-memory lease. The [earlier experiment](../assurance/REPORT.md) increased a floor, used different worker and storage arrangements and timed pending-call checks. The numbers cannot establish a speedup or a global delivery deadline.

After each ordinary confirmation the pending sender failed, the four selected custodians refused the signing requests, and all five databases rejected reinstallation after reopening. The combined total is 60 blocked pending senders, 240 post-cutoff signing refusals and 300 stale enrollment refusals. Each series also ran one separate delay control, excluded from the statistics.

**A usable authorization window remains before delivery.** In the two-machine delay control the authority finished signing at 0.4962 ms. The controller deliberately held back A's notice. A's custodian still returned a valid signature, verified by the controller at 104.2245 ms. Dispatch to A began at 104.2249 ms. All confirmations arrived by 105.2643 ms. The pending sender subsequently refused to proceed. This is a pre-dispatch delay spanning an additional authorized signing request. It is not a network transit estimate or evidence of a complete stale release.

## Recovery and continuing compromise

One paired control retained the old primary, transport and permit material across retirement and database reopening. All 15 enrolled role keys changed and all seven new handshake identifiers differed. The old primary and old permit were rejected by fresh custodians. The old transport key failed the local enrollment match when constructing a party. A subsequent clean transaction with another fresh enrollment completed. These are concrete rejection and resumption tests. They do not prove computational independence of every derived secret.

An honest journal rejects a previously seen role key in any slot, including a different role's slot. Only locally accepted enrollments enter that history. It cannot detect an unseen enrollment, prevent host rollback or protect an issuer that has been taken over. Read-only storage failures close use. A terminal epoch disables further enrollment. Every enrollment changes its transaction domain while keeping the issuer and permit anchors. Only a new trust namespace, for example after epoch exhaustion, requires a separate bootstrap. The [contract](CONTRACT.md) describes the operational assumptions.

Once an operator regains trusted control, it can revoke the affected domain, stop old sessions, replace all role credentials, enforce fresh enrollment and start new channels. Continued access to new keys or continued control of the authorization path defeats this procedure. There is no healing claim within an already compromised symmetric record chain. A can retain the original input and B can retain any permitted output. See the [Double Ratchet recovery discussion](https://signal.org/docs/specifications/doubleratchet/) and [RFC 9420](https://www.rfc-editor.org/rfc/rfc9420.html) for background on post-compromise security. This protocol does not implement either standard.

## Exact calculation and symbolic results

For a single bit, enumerate independent uniform K, U, V, P, Q and R. Put S = K XOR U XOR V. The retained factors are U, V, (P,Q), (S XOR P,R), and (S XOR Q,S XOR R). [The calculation](sharing.py) calls the actual split and join routines on broadcast bits and considers all 64 assignments and all 32 subsets. Four subsets contain U, V and at least two witness fragments. For those, the conditional distributions given K = 0 and K = 1 are disjoint. The other 28 have identical distributions, with total variation distance zero. Independent bit positions extend the argument to the retained factors of a 256-bit mask. This calculation excludes ciphertext, timing, working memory, accumulated disclosures and active manipulation. [Full distributions summary](results/sharing.json).

With all four active primary signing credentials exposed, ProVerif 2.05 returned the following results.

| Written model | Successful properties | Reachability | Weakened variants falsified |
|---|---|---|---:|
| [Approval layer](approval.pv) assuming established channels | Release requires four second signatures, second signature implies policy authorization, authorization requires private consent, payload and wrapping secrets remain hidden | Release reachable | [10/10](results/proof.json) |
| [Combined model](dual.pv) with seven idealized handshakes | The five above plus link acceptance implies responder finish and release requires all seven accepted links | Release reachable | [5/5](results/combined.json) |

Each issuer waits for the public request and a matching message from a private decision process. Both models found release unreachable when the private process withheld its message. In each, removing the private-input check falsified the corresponding authorization query. A preceding draft used only the public request. We excluded its authorization result. The private event represents a trusted decision. The models do not verify how a person reaches it.

The two models share assumptions and queries. Do not add their successes as independent evidence. Each models one transaction with pair 12. The combined model assigns a fresh scope after a trusted private join of seven accepted links. The implementation uses a hash over the roster, transaction and ordered channel bindings. Four [draft encodings](inconclusive/) with an explicit symbolic transcript hash did not finish during their runs. These run durations are operator observations. Raw timeout transcripts are outside the archive. The first was stopped after more than 180 seconds and the other three reached 140-second limits. Their status is **unresolved**. The simpler join abstraction gives a more limited result. It cannot establish security of the exact combiner or a proof of the complete implementation.

The models idealize the hybrid KEM, signing, record encryption, reconstruction, enrollment and coordination. They omit operating systems, inter-transaction concurrency, implementation threads, storage, policy expiry and the optional browser step. The [symbolic verifier](https://bblanche.gitlabpages.inria.fr/proverif/) and the finite calculation answer different questions. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) specifies ML-DSA. [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) discusses KEM use. No certification of QGC1 follows from the algorithms it uses.

## Browser verification and physical limits

An optional [WebAuthn gate](user_gate.py) binds a fresh challenge to the permit bytes. The Edge test used a new profile and a [virtual authenticator](https://developer.chrome.com/docs/devtools/webauthn/) on an intercepted test origin. All three pair selections completed with local custodians. Six negative cases rejected replay, an older challenge, altered intent, missing user verification, an invalid signature and an origin mismatch. [Browser evidence](results/browser.json). The fixture uses [Yubico's verifier](https://developers.yubico.com/python-fido2/API_Documentation/autoapi/fido2/server/index.html) with the [WebAuthn interface](https://www.w3.org/TR/webauthn-3/).

The browser step gates issuance of a permit. The fixture accepts virtual registration and has no attestation trust store. The browser does not hold the ML-DSA signing keys. The Windows platform provider again returned `0x80090030` on opening. The Linux account exposed no TPM device node. The [platform record](results/platform.json) leaves physical key protection unverified. Distinct processes under one administrator cannot establish independent custody. An external team still needs to reproduce the experiment from the contract, validate separately operated signers and perform an independent audit. This release offers no universal deployment guarantee.
