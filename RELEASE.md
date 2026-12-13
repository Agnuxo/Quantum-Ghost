# Quantum Ghost v1.0.0

13 December 2026 · Francisco Angulo de Lafuente · [MIT](LICENSE)

Final research scope for QGO1. Each object has one fresh master, one successful permit and four signed approvals. Two witnesses independently generate ticket keys during preparation. Each grant uses fresh inputs from the approved recipient and witness. The virtual WebAuthn experiment demonstrates credential possession plus local verification subject to its assumptions. The trusted recipient returns authenticated bytes in memory.

With one permit for 1 MiB, the first series took 3.9205 s and the clean replay 3.5111 s at the median. The clean median was 1,920,632.0 application bytes. Relative to the archived QGF4 run (862.03 s and 221,773,524 bytes), the descriptive reductions are 99.59% in time and 99.13% in bytes. These compare a single traced historical run with six current local observations. There is no network throughput claim.

| Profile | Input, bytes | n | Median s | Range s | Median app bytes | Range bytes |
|---|---:|---:|---:|---|---:|---|
| QGF4 | 32 | 6 | 4.4062 | 3.6283–4.9289 | 862,932.0 | 862,932–862,932 |
| QGF4, recorded | 1,048,576 | 1 | 862.0290 | Single observation | 221,773,524 | Fixed |
| QGO1 first | 32 | 6 | 3.4496 | 2.6487–4.1608 | 868,046.5 | 867,959–868,134 |
| QGO1 first | 1,048,576 | 6 | 3.9205 | 3.2994–4.9716 | 1,920,632.0 | 1,920,631–1,920,633 |
| QGO1 clean | 32 | 6 | 3.8935 | 2.6494–4.2328 | 867,960.0 | 867,959–867,960 |
| QGO1 clean | 1,048,576 | 6 | 3.5111 | 2.6797–5.7924 | 1,920,632.0 | 1,920,631–1,920,804 |

The clean replay completed 21 wire recoveries, 210 expected wire denials, 49 additional controls and four mixed-language object transfers. Nine bounded ProVerif properties held and nine weakening controls failed as expected.

**Important limits.** A master authorizes the whole object. There is no remaining per-page veto. A copy with access to the enrolled authenticator could win. Restoring both records allowed a second authorization. A malicious sender or an approved recipient can keep the message. There is no physical token evidence, independent assessment, full computational proof, production deployment or claim of physical quantum advantage. Historical profiles remain frozen under history.

See [measurements](RESULTS.md), [canonical specification](SPEC.md), [risk assessment](SECURITY.md), [credits](CREDITS.md) and [scope exclusions](FUTURE.md). Use the separately published SHA-256 for the named ZIP. Automatically generated repository downloads can have different encodings and checksums.

## Rebuilding the named ZIP

Use a clean checkout of v1.0.0, with byte conversion disabled. Include all tracked files, including the root SHA256SUMS.txt. The manifest covers every tracked file except itself. The build used CPython 3.13.7 with zlib 1.3.1. Sort slash-separated relative paths lexicographically, prepend Quantum-Ghost-v1.0.0/ and add each as a regular file without directory entries. For each file use zipfile.ZipInfo with date_time (2026, 12, 13, 0, 0, 0), create_system 3 and external_attr 0o100644 shifted left by 16 bits. Use ZIP_DEFLATED with compresslevel 6 on each writestr call. ZIP encoders can vary. Verify the extracted bytes against the manifest and the tagged tree in addition to checking the published archive digest.
