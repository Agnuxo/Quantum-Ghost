# Replication record

The [QGL2 extension](quorum/REPORT.md) has separate measurements and was added after the initial study. The public release preserves the study in the private research kit identified by the following SHA-256 digest.

~~~text
3ab6103012263ff0362f549384e678990d7836e79eba1ecdf95176e095b4343c  Quantum-Ghost-Live-1.0.0.zip
~~~

The measured ideal population covered 256 pairs of inputs and 25 boundaries per pair. The two phase encodings were compared at each boundary on six proper subsets. The 1,024 rows combine the ideal population with three defined noise profiles. A fresh extraction reproduced the [CSV](evidence/physics/population.csv) byte for byte in the original environment.

The first cross-runtime run had insufficient detail to establish where a denial occurred. A separate [instrumented replication](evidence/audit/rejection-trace.json) confirmed the expected rejection step in each negative case. Only one complete series contributes to the headline counts.

An integrity check on a temporary copy rejected a changed CSV. The [manifest](SHA256SUMS.txt) is unsigned and protects against accidental inconsistency when obtained from a trusted copy. It cannot authenticate itself. Verification against an independent implementation, dedicated hardware, adversarial scheduling and a public security review remain open.

All locally reproduced results apply only to the stated models. [Reproduction steps](docs/REPRODUCE.md) · [Scope](docs/SECURITY.md) · [Media checks](media/verification.json)
