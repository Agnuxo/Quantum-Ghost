# What the protocols address

These are design comparisons against published specifications. There is no head-to-head benchmark, security ranking or interoperability claim with the projects in this table.

| Reference | Primary task and mechanism | How QGO1 differs |
|---|---|---|
| [Signal PQXDH](https://signal.org/docs/specifications/pqxdh/) and [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/) | Asynchronous conversation setup and evolving message keys, including ratchet mechanisms for recovery under stated assumptions | QGO1 needs online participants to release an object. It provides no comparable asynchronous conversation or sustained-compromise recovery. |
| [Noise Protocol Framework](https://noiseprotocol.org/noise.html) | A framework for handshake patterns, transcript binding and encrypted sessions | QGO1 fixes a specific suite, role roster and release procedure. It has no Noise protocol name, pattern compatibility or claim about every possible Noise extension. |
| [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) with [hybrid key agreement](https://datatracker.ietf.org/doc/rfc10024/) | Standardized peer transport, including hybrid key shares in the referenced specification. Transport certificates and application authorization are separate concerns. | QGO1 puts object release under a permit and a witness pair. It does not implement a TLS stack or replace web transport. Its byte counts exclude transport and network framing. |
| [Threshold Access Control, TACo](https://github.com/nucypher/nucypher) | Independently operated nodes evaluate conditions before providing decryption or signing material | Conditional threshold access is established prior work. QGO1 measures a selected pair and local journal policy with two signature families. Its fixture lacks independently operated nodes. |

## Interpreting the experiment

The engineering contribution is an explicit combination of signed witness selection, independent ticket keys, per-observation return inputs, dual approvals and a one-object envelope with a testable copy boundary. Envelope encryption, threshold policies, key derivation, challenge binding and WebAuthn all have prior art. No priority claim is made.

The direct comparator is [QGF4](history/Quantum-Ghost-QGF4/REPORT.md). It obtains a separate approval for every page. QGO1 intentionally authorizes all chunks together. The large-object improvement is the consequence of the changed frequency of the ceremony. It does not demonstrate a faster signature algorithm or identical revocation semantics.
