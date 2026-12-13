# Security and evidence boundary

This MIT research release runs locally on disposable data. Keep test signers, diagnostic hooks, virtual authenticators, local Python bridges and the Node fixture away from untrusted callers. Only the [object host](protocol/host.py) applies the complete policy. The low-level APIs intentionally support isolated cryptographic tests. Direct use can bypass host policy.

## Assets, adversary and trust

The objective is to condition one object's recovery on the signed request, four distinct role approvals and an independent credential check. Consider a network observer able to reorder, drop, replay and change messages, a single copied approval component, one colluding holder, selected key-exchange disclosures and restoration of local records. The application must authenticate the roster, verifier, trusted display, destination, policy metadata and user decision. Pin the credential at enrollment. A local yes callback is synthetic consent. The fixture runs roles under one administrator who can observe private values and bypass checks.

| Observation | Supported interpretation | Boundary |
|---|---|---|
| A and B plus one witness do not determine the encapsulation blind in the retained-share model | Exact one-bit enumeration of the XOR subproblem | A initially creates the blind and all deposits. A dishonest sender can keep them. |
| Each witness chooses a separate random ticket key | No preparation role needs both keys under the honest interface | C is a pair of ticket keys. No common public key is generated. A malicious host can inspect both roles. |
| Both observation inputs must match each ticket and transcript | A decoded grant alone lacks B's earlier secret | A party with both decoded directions and the corresponding context can derive the return key. No post-compromise recovery is established. |
| Copying the registered primary approval credential succeeds at primary signing | A second component, valid permit and live role journal are still needed | A complete software signing credential can sign. No hardware protection for the PQ keys was demonstrated. |
| A second authenticator failed | The challenge requires the registered credential and verified local interaction | A shared device, proxied interaction or access to the original authenticator defeats exclusive trajectory claims. |
| One record restored after completion blocked reuse | One retained claim sufficed in these tests | Restoring both records allowed a fresh ceremony with the same token. A new token is a different request. |
| No plaintext staging file | B verifies records in RAM and the caller receives bytes | An authorized receiver can copy the output. Memory dumps, paging, backups of input files and the caller's own writes were not covered. |

## Failure combinations

The [disclosure experiments](protocol/controls.py) model a lattice failure L by revealing ML-KEM outputs and allowing the ML-DSA component, an HQC failure H by revealing its KEM outputs, a classical failure X by revealing X25519 outputs, and an SLH-DSA failure S by allowing that component to sign. Sixteen subsets are checked. The experiment gives both sealed deposits and tests incorrect or absent contributions with the real library calls. It does not simulate a generic break of hash functions, AES-GCM, HKDF, randomness, a parser, the endpoint or a shared provider.

- L alone reveals one family of wrappers and one signing component. H alone opens the B wrapper. X alone opens the two inner witness wrappers when the test supplies them. S alone permits one signature component. None of these individual disclosures recovered the protected payload in that experiment.
- L + H + X permits passive recovery in the supplied view with the needed transcript and deposits. L + S permits a dual signature under a fully disclosed signing identity. Active impersonation of enough authorities, possession of a master, collusion before erasure or host compromise can bypass other protections. These are different failure paths.
- An attack on SHA-2 as a primitive affects commitments, signatures, key derivation and the trust bootstrap together. The S test is strictly about the SLH-DSA signing capability. It does not establish survival of a general SHA-2 failure.

A multicomponent construction is not a security reduction. HQC is an experimental provider-specific encoding. The two language implementations use the same Python HQC provider. An implementation defect there is correlated.

## Authentication and lifecycle

A permit is bound to the exact attempt and signed after WebAuthn verification. The server requires UP, UV, a pinned credential and clear backup flags. No attestation policy establishes a manufacturer, hardware provenance or resistance to key extraction. The virtual test uses a locally intercepted origin and separate browser processes. It cannot identify a human or demonstrate that two people are different. Possession of a device credential plus local verification is the intended operational interpretation, conditional on trustworthy enrollment and authenticators. Restoring verifier state can resurrect a previously accepted assertion. No physical device or biometric claim is warranted.

The issuer, witness memberships, SQLite files, OS clocks, protected directories and application operator are trusted. Both file stores and the attempt ledger are local. Updates are ordered and separately durable. There is no distributed transaction. Do not retry an uncertain release automatically. A crash, cancellation or partial write can permanently consume a token. A negative acknowledgement does not mean no state changed. The cancellation action operates on the whole token. Only two confirmations count. Recovery after irreversible disclosure is impossible.

Each object has one authorization boundary. Anyone with the authenticated object and master can open all its chunks. Independent subkeys do not give independent revocation or secrecy after master disclosure. A compromised chunk key alone is a narrower exposure under the HKDF assumption. Objects leak chunk count, timing and participation. A trusted operator sees the exact length and plaintext digest, which may identify a predictable input.

Each forced exit left eight protocol database files inside the isolated child directory. The test scans every regular file there for a distinctive test marker. The separately running virtual browser and its temporary profile are outside this scan. No API in the final data path needs a plaintext staging file. The old QGF4 demonstration deliberately retains its original unsafe staging experiment under history. Operating systems can still persist process memory. Sampled wall and monotonic checks require honest clocks. The host samples the remaining 30-second challenge budget again after worker startup and applies that duration to the queue wait. It rejects a response sampled at or after expiry. This is a sampled deadline, without a hard real-time guarantee on return. A timed-out worker can remain blocked in the external adapter. Its late response has a private queue and must not be used. Retire a nonresponsive adapter before reuse. This timeout does not bound enrollment, other host callbacks, storage, platform stalls or process cleanup. The last check precedes return and cannot constrain subsequent scheduling. There is no independent security audit, production deployment, compliance certification, security guarantee or evidence of physical quantum advantage.

## Reporting

Send a minimal synthetic reproducer privately to the project maintainer through an established private channel. Include the release digest and the failed assertion. Keep real credentials, keys, personal information and production data out of public issues.
