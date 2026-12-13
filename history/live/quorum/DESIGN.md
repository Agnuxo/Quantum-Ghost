# Release security design and decision record

Francisco Angulo de Lafuente · 12 December 2026 · MIT

## Five decisions before implementation

1. **Independent contribution.** Each of three witnesses samples a fresh local 32-byte wrapping key Cᵢ. It never gives that key to the endpoints. It seals its fragment under Cᵢ and drops the open fragment. Each of three pairs can later supply two fragments. A single fragment is statistically independent of the witness mask in the bare splitting scheme. Test all pairs, partial coalitions and cross-operation substitutions. A local wrapping key is distinct from the mask the sender split. A complete record of the sender during encryption contains the original data. It is logically impossible to promise confidentiality from that record.
2. **Lifetime.** No database, file or log holds the wrapping keys. Consume each key before returning a grant. Enforce monotonic deadlines on every action and terminal cleanup on error. Test double reads, timeout and all interrupted prefixes. Managed runtimes, snapshots, swap, dumps, backups, privileged hosts and retained copies defeat physical deletion claims. A host must destroy an idle session on timeout and cancel on suspend.
3. **Binding.** Use seven fresh pairwise handshakes with distinct contexts. All votes sign the roster epoch, transaction, ordered complete handshake digests, encrypted object digest, recipient challenge and three witness ticket commitments through one common hash. Each role verifies its own channels and locally expected transaction. Bind role names and key purpose separately. Test changes to each field with the original approval and require rejection.
4. **Indispensability.** A retains U, B contributes V, and the sender divides the remaining mask S = K XOR U XOR V among three witnesses. Every pair of witnesses can recover S. The operative claim concerns an honest execution *after* preparation and disposal of transient inputs. It does not survive copying the original key, both endpoint histories, or an already approved grant. Require a second independently held approval key per role. One copied transport credential cannot create the corresponding vote. Copying all credentials is indistinguishable from their use by the legitimate owner.
5. **Detection.** Authenticated frames reject unexpected changes, sequence numbers and channel substitution. Missing approvals and messages stop progress. Silence is observed only at a deadline. An undetectable local copy is outside the network model. Reject retry with a used instance and abandon an interrupted transaction. No claims of global once-only semantics or automatic breach detection.

## Wire design

Seven ordered channels AB, A1, A2, A3, B1, B2, B3 use QGP2. ML-KEM-768 and ephemeral X25519 are combined in the transcript-salted derivation. Sign both flights with pinned ML-DSA-65 identities. Verify both confirmations. Derive and discard a fresh traffic key at each step from a direction-specific evolving secret. One operation per channel, no resumption. A new transaction requires all-new handshakes. Use one fixed record size and bounded application inputs.

B sends a fresh challenge and V to A. A encrypts one padded object and distributes the blinded witness fragments and the object digest. Each witness seals its own fragment and issues a fresh challenge in its ticket. B and A verify the ticket set and approve a common binding using separate operator keys. Authorised A releases U to B. Each approving witness verifies both endpoint signatures and its own independent local decision, then opens and consumes its ticket. B must obtain two distinct signed grants and authenticate the padded object. All three witnesses participate at setup. Any two can complete release afterwards.

## Evidence contract

Preserve the previous release as the baseline. Record the new implementation, measured costs, public vectors, model scope, expected denials and positive counterexamples separately. An idealised symbolic result cannot establish byte-parser safety, physical custody or identity binding outside the model. The simulator remains separate. No usable key is derived from the simulated state.
