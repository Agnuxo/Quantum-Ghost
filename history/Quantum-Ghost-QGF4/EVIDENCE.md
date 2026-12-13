# Evidence map

All material is synthetic. No real user's content, private key or request token appears in the study reports. The control includes deliberately public test credentials and vectors. Do not reuse them.

| Directory | Contents | Interpretation |
|---|---|---|
| [pilot](evidence/pilot) | First matched series, long strict file, journal experiment and historical negative controls | Early implementation. Pre-sync authorization can expire before dispatch. |
| [pilot-replay](evidence/pilot-replay) | Second matched series and functional tests in a fresh installation | Historical, same host. |
| [revision](evidence/revision) | Authorization after synchronization, dual cancellation, controlled failures, new timing and long file | A transient backward sample at an individual permit read could still be missed. |
| [revision-replay](evidence/revision-replay) | Fresh installation, second matched series and repeated controls | Historical, same host. |
| [final](evidence/final) | Clock guards on all four host permit reads and final full series | This is the shipped source. |
| [final-replay](evidence/final-replay) | Second final series in a separate clean source tree | Same host and installed dependencies. Repeats the functional and matched trials, excluding the 1 MiB case. |
| [inherited](evidence/inherited) | Fresh regression suite from the unchanged parent | Includes 21 recoveries and 210 expected wire refusals. It does not test a second full QGF4 host. |

The pilot and intermediate source files are inert text for forensic comparison. The only active QGF4 host implementation in this package is [qgf4.py](qgf4.py). The archived source texts preserve the original notices. Do not load historical files as production code.

## Interpretation and schedule

The [initial plan](PLAN.md) preceded the measurements. The [storage plan](ADDITIONAL-PLAN.md) followed the first timing result. The [amendment](AMENDMENT.md) explains the additional review controls. Reopening connections in the existing lab retains the current authority. The forced-exit controls separately use a public pin to check existing records. No persistent production signing or recovery service was tested.

The same Windows computer ran concurrent workloads, especially in the intermediate series. They affected CPU, filesystem and SQLite costs. The reported bootstrap samples the paired workload, without removing interference or implying general performance bounds. A single 1 MiB strict trial per code revision is a correctness observation. Do not use the elapsed difference between those three runs as a speedup estimate. Each revision has a different test surface. Each generation has a paired replay. The final replay uses a separate copy of the exact host and the same fresh interpreter as the main run. The two additional accounting and scope checks in the main final series ran as separate commands. The replay ran them through the combined runner.

In the timing script each arm uses a new authority and empty disposable database set. Both arms include the strict transfer and final link. The outer timer excludes creation of the lab, input generation and the separate on-disk verification of the published file. All measured samples are included. Each block contains the same size and pair. Alternating order and three sizes are deterministic. The paired statistic is the median of within-block differences. Its interval uses order statistics 250 and 9,750 from 10,000 resampled medians, seed 4422. A positive value means the new path took longer. Values include no user interaction or wide-area transport.

The long-run trace includes allocation tracing. The reported peak concerns Python allocations, excluding memory in native libraries, disk, filesystem cache and other processes. The serial byte ledger counts application frames and one enrollment and permit per approved page. It excludes out-of-band policy transfer, actual database writes, transport framing and retrieval requests. This protocol is expensive for large files.

## Recheck

The package verifier uses only Python's standard library. The separate runner calls the pinned dependencies and external verification tools. SHA-256 files are unsigned. They identify a copy and are not an authentication mechanism. Preserve the ZIP and outer integrity record together. Read [SECURITY.md](SECURITY.md), [CREDITS.md](CREDITS.md) and [REUSE.md](REUSE.md) before considering any redistribution.
