# Quantum Ghost | Object release freeze

Francisco Angulo de Lafuente · 13 December 2026 · MIT · Synthetic experiments

## Fixed design and hypotheses

A -> encrypt chunks in memory under keys derived from a fresh 32-byte master. The two selected witnesses independently seal different indispensable capsule shares under C1 and C2. C is the ordered pair of ticket keys. No preparation role needs the pair. A still knows the input, master and unwrapped deposits. The claim concerns the honest role interfaces. All simulation roles run under one administrator.
  
Object commitment -> challenge over the enrollment, transaction, object and transcript -> verified local assertion -> dual signed permit -> A, B and two witness approvals -> fresh contributions protect ticket keys -> B authenticates every chunk before returning bytes in memory.

Use one ceremony per successful object without failover. Never migrate an approval on failure. Each early replacement requires a new attempt. Late refusal consumes the request. This changes the consent unit. Per-page veto and immediate recall after disclosure are not hypotheses.

1. Recover a 32-byte secret and 1,048,576 bytes under one consent and four role approvals. Compare direct application bytes plus one control copy with the fixed QGF4 evidence. For the larger input require at least 95% fewer bytes and 90% lower local median time than the single archived traced run. For small inputs report costs without a superiority hypothesis.
2. Run six matched pairs, alternating size order, cycling permitted pair and excluding one warmup per size. Include the WebAuthn assertion, signing, record commits and object verification. Exclude initial browser startup, registration, environment setup and network latency. Report all retained samples, medians and ranges. Rerun from an isolated checkout with fresh dependencies. Use the same deterministic large source as QGF4. The historical comparison is descriptive and unpaired.
3. Exercise all omitted approvals, malformed frames, replay, family disclosures, one colluding holder, copied approval factors, restoration and expiry. Test both needed share paths, box faults and the honest control. Test an independently computed wire and object vector with Python and JavaScript. Record shared providers.
4. Fork identical pending state before local verification. Test an absent or different authenticator, missing UV, replay, the enrolled authenticator, and an intentionally permissive control where a copy can ask the enrolled device. Run the copy first as well as second. Include a post-release copy control. A valid assertion supports possession plus local verification only.
5. Interrupt child processes before return at the ciphertext, plaintext and commit boundaries. Scan the isolated output paths for a distinctive marker. Run rollback, forward timeout and clock regression controls. Explicitly exclude memory dumps, OS paging and malware.
6. Require reachable success and meaningful weakened variants of a symbolic model. Preserve negative results and distinguish model assumptions, role-level reasoning, measurements and deployment limitations. Publish only after a successful clean replay.
