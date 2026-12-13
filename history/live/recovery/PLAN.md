# Dual custody and recovery experiment

Francisco Angulo de Lafuente · 13 December 2026 · MIT

This local plan precedes the new implementation runs. The hash is a content reference. There is no independent timestamp or external preregistration. Use generated fixtures only. Preserve absent hardware and negative controls as findings.

## Scope

Test an opt-in experimental extension to QGL2. Select all witness pairs. The application still requires A, B and two selected witnesses after all three prepare. Bind the entire enrollment, fresh transaction and separate policy decision to each use. Never retry under an older profile.

    signed 15-key enrollment -> seven fresh hybrid channels -> encrypted offer + tickets
    authenticated intent + primary signature -> separate one-use custodian
    two signatures per acting role -> peer verification -> selected grants -> output
    signed cutoff -> local durable denial + process acknowledgments -> fresh enrollment

## Acceptance criteria

1. Measure local and two-machine delivery using the same success matrix of pairs 12, 13, 23 and lengths 1, 1063, 4092. Compare recovered bytes against expected bytes. Record exact generated and forwarded protocol costs separately from approval IPC. A difference in positive sizes within a profile warrants investigation.
2. Require verification at the consuming peer. Test each of the four acting roles with a missing or invalid additional signature. Deny a copied primary used outside authorized intent, incorrect authorized context, a duplicate request, an expired authorization and a retired enrollment. Include positive controls where the active software key copy is accepted as a primary and full trusted authorization still permits delivery.
3. Exercise fresh operation, pending operation at retirement, rejection of prior material and resumption with replacement credentials and channels. Include all roles, replacement of each key position, storage reopen and terminal epochs. Separate rotation after access is removed from continued control of current signing and decision capabilities.
4. Collect at least 30 separate five-custodian cutoff confirmations on the two-machine path. Report decision through final acknowledgment with the median, nearest-rank p95 and maximum. Measure delay before dispatch separately. Keep startup and enrollment outside these intervals. Missing or late responses cannot be counted as denials.
5. Check every subset of retained factors for reconstruction and marginal independence in the one-bit linear sharing model. Check the additional approval conditions with a symbolic model, reachability and deliberately weakened variants. Do not equate any idealization with a computational proof of the whole system.
6. Re-run the previous release checks. Replay the new local checks from the final extracted distribution. Check the public archive if published. Report the exact tested platforms and whether any hardware, external administrative domain or outside review actually participated. No adoption or absolute security claim.
