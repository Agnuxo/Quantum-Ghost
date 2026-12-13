# Review amendment and evidence history

After starting the original 1 MiB run and its matched replay, we added controls for the distinction between an individual stop and a complete administrative stop, cancellation during staging, deadline checks, restoration order, role count, authority continuity and epoch exhaustion. This note records post-plan changes. No claim is made that these additional checks were prespecified.

Pilot qgf4.py SHA-256: 242f8e3499ff577a3dd8c10011a4a4a7e2fdb1763c20728435e760e6ab904d9e.

In the pilot, the link could be dispatched even when the last filesystem sync returned at the deadline. We represented the boundary by setting the test wall clock to the exclusive expiration value on fsync return. The pilot published the synthetic file. A local cancellation at the left store also disappeared after restoring that one store. A newly constructed lab could not open databases with the previous anchor.

The revised implementation moves both publication transitions after fsync, adds a clock check immediately before link dispatch and introduces Guard.cancel. The old single-store stop remains a local administrative primitive. The post-review test retains this failure as a control. The strengthened cancellation needs durable confirmation from both stores. The revision cannot keep a stop if both stores are rolled back, and it cannot guarantee an atomic OS deadline. The tests/late.py pilot switch expresses expectations for the obsolete code path. It must not be used to configure production behavior.

Three host revisions share the prespecified study plan and identical QG22 source. Use the actual host digests below for timing attribution. Paths are relative to the distributed archive.

| Generation and results under evidence | SHA-256 of qgf4.py | Isolated permit-clock intervention |
|---|---|---|
| pilot and pilot-replay, including the additional storage study in pilot | 242f8e3499ff577a3dd8c10011a4a4a7e2fdb1763c20728435e760e6ab904d9e | Not run |
| revision and revision-replay | 284135517e4c9045ecc4459e63b5aa71de475db5553d3fabe31d91b8aa9f128b | One backward wall reading went undetected |
| final and final-replay | 09141a1fbfbe579b848a048c1357a54ceb5016ffb2e3ede1bf5f5e959a088185 | Each of four one-step wall regressions blocked publication |

The deployment model assumes a trustworthy OS monotonic clock. A separate [scope check](tests/scope.py) supplies decreasing monotonic values below the deadline. The implementation accepts those values. That test also confirms that one validated, immutable page can be held through a replacement and two consent decisions. The first attempt to instrument the HMAC counter saw a mock wrapper instead of its caller. The corrected test directly installs a counting function and checks the published digest.

## Additional boundary tests

The intermediate revision rechecked expiry after fsync but still used direct clock reads to compare four QG22 permit limits. A targeted one-second artificial regression isolated to a permit read could go undetected. The final implementation runs every such host check through the guarded clock and has four corresponding tests. The earlier series measures the earlier code. The final hardened suite repeats the relevant cases separately.

New administrative tests use a second thread to distinguish an invalid cross-thread connection from the separate-connection adapter. A forced exit after synchronization leaves the named private plaintext in the destination directory. The test verifies this residual condition using a disposable directory and preserves only outcome flags and byte counts.

The supplemental controls, clock hardening and concurrency adapter were developed after the original plan. They cannot establish production readiness. See [the security limits](SECURITY.md).
