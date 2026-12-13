# QGF2 experiment protocol

Francisco Angulo de Lafuente · 13 December 2026 · MIT

The first pilot of the grouped protocol took 994 ms with sequential witness decisions. That observation informed the design. Exclude it and the subsequent warm-ups from the paired comparison. Archive the SHA-256 of this plan before the trials.

**Hypotheses.** Grouping distinct authenticated leaves by signer and flight reduces signing work and bytes on a shared broadcast medium. Count each detached attachment once at injection and once for every actual consumer at the receiver boundary. We expect no point-to-point gain from a cold digest lookup. Measure that increase. Test a native signer and concurrency separately.

**Design.** Twelve matched blocks, four arms, one warm-up per arm. Cycle a balanced four-order schedule with each arm in each position three times. Cover all three pairs and sizes 1, 1063 and 4092, each four times. Compare QGF1, QGF2 sequential with the same provider, QGF2 with OpenSSL signing and QGF2 with OpenSSL and four worker threads. Retain all trials. Report medians and ranges. Bootstrap 10,000 resamples of the paired log speed ratios using a fixed seed, reporting the median ratio and percentile interval. This is a local descriptive resampling exercise. Repeated measures on one host do not represent a population of machines.

**Endpoints.** Time first handshake to verified release, plus a separate interval including per-operation provisioning. Exclude imports, initial authority creation, storage setup and process launch. Include policy and permit computation. No real network delay. Compare generated, forwarded, multicast and full replicated bytes. All intended receivers must check both signatures and the exact message. Rejection, counted attachments, complete plaintext equality, key freshness and a successful positive control are prerequisites for any performance claim. Preserve failures and separate unresolved security questions.
