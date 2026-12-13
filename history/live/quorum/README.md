# Quorum experiment · QGL2 0.2.0

This is a research extension to the [original kit](../README.md). Read the [design decisions](DESIGN.md), [wire specification](../SPEC.md), [security model](../SECURITY.md) and [technical report](REPORT.md).

## Replay

From the repository root, use the same Python environment as the [primary experiment](../docs/REPRODUCE.md), plus Node.js 22.18. No new npm installation is required for testing. All local approvals are scripted. Never accept control commands from network peers.

~~~sh
python -B quorum/verify.py
~~~

This command checks the archived lengths and sharing vector, exhausts the single-bit share distributions, enumerates 512 classical parity cases, creates fresh identities, repeats the entire cross-runtime experiment and compares each outcome. It runs the directory controls with a disposable authority. It does not claim that a real operator is independent. A new measurement file can be generated with the following command using a fresh path.

~~~sh
python -B quorum/exercise.py ../measurements-new.json
~~~

The [Python](quorum.py) and [JavaScript](quorum.mjs) role implementations expose local methods for the seven steps. The [loopback harness](exercise.py) and [JavaScript adapter](fixtures.mjs) are test code. Identity seeds, signatures from private users and real-world content are never required. The published fixture in [measurements.json](measurements.json) contains public dummy pads and mask only. Handshakes deliberately use fresh randomness. For exact application vectors of the older protocol see [the QGL1 fixture](../tests/vector.json).

## Formal checks

Install the academic [ProVerif 2.05 distribution](https://bblanche.gitlabpages.inria.fr/proverif/install.html). Pass a path to the executable if it is outside PATH.

~~~sh
python -B quorum/formal.py proverif
~~~

The command checks both models and builds three weaker controls in a temporary directory. Compare outcomes with [the archived output](formal.json). A false answer to a negative reachability query means the success event is reachable. See [the report](REPORT.md) before interpreting the result.

## Rebuild the JavaScript channel

Use a disposable checkout. Dependencies and their original notices are in [the base package](../base/THIRD_PARTY.md).

~~~sh
npm ci --prefix base --ignore-scripts --no-audit --no-fund
node quorum/build.mjs
python -B quorum/verify.py
~~~

The generated ECMAScript bundle uses Web Crypto and the pinned noble implementations. The host must provide X25519 support. QGL2 ran in Node. Browser coverage in the earlier matrix applies only to QGL1.
