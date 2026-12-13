# Quantum Ghost

**Object authorization with two selected witnesses**  
Francisco Angulo de Lafuente · [ORCID 0009-0001-1634-7063](https://orcid.org/0009-0001-1634-7063) · [MIT](LICENSE) · v1.0.0 · Experimental research

![From a single authorization to authenticated object recovery](figures/object.gif)

Quantum Ghost is a research protocol for releasing an encrypted object. In the final **QGO1** profile, a sender, a recipient and two of three eligible witnesses approve one 120-byte capsule. It contains a fresh master key and commits to every ciphertext record. A failed early attempt needs another consent. The fixed suite uses ML-KEM-768, HQC-192, X25519, ML-DSA-65 and SLH-DSA-SHA2-192f.

[Specification](SPEC.md) · [Results and controls](RESULTS.md) · [Security](SECURITY.md) · [Comparison](COMPARISON.md) · [Credits](CREDITS.md) · [Release notes](RELEASE.md) · [Future work](FUTURE.md)

## Why the large object costs less

One successful 1 MiB transfer needs a single permit and four role approvals. QGF4 required 257 separate permits and 1,028 role approvals. The clean replay took **3.51 seconds** at the median and used about **1.92 MB** of serialized application data, compared with **221.77 MB** for QGF4. The earlier baseline excluded WebAuthn. Neither figure measures network packets. See [measurements](RESULTS.md) for all trial values, the small-object cost, timing boundaries and a fresh installation.

The change removes the independent veto on each page. An approved master covers the entire object. A compromised endpoint can keep plaintext. Use a disposable test environment with synthetic data only. This profile should not be used for production secrets.

## What was observed

![Two client copies with and without access to the enrolled authenticator](figures/copy.gif)

- Each selected witness independently draws one ticket key. The ordered pair C is fixed during preparation. A knows the input, master and both initial deposits. The two ticket keys stay separate at the role interfaces until authorized recovery. No physical quantum process or indeterminate state is involved.
- Each witness draws fresh session material after its approval. A replay of an old grant fails against a fresh transcript.
- A virtual WebAuthn authenticator enforced the registered credential and local user verification. The copy with another authenticator failed. A copy with access to the enrolled authenticator could also proceed. A restored verifier accepted the same assertion again. These experiments cannot prove unique personal identity or an exclusive trajectory.
- The reference host returns authenticated bytes in memory. It never writes an output file. Forced-exit tests inspect protocol files. They cannot establish secure erasure or exclude OS paging.
- Python and JavaScript interoperate on the wire and the object data path. The Python host implements the journal and WebAuthn policy. Both use the same Python HQC provider. A symbolic model checks a bounded abstraction. See the [limits](SECURITY.md).

## Reproduce the final experiment

Use a fresh extraction of this repository, with no sibling code required. The tested platform is Windows x86-64, CPython 3.13.7, Node.js 22.18.0 with npm, Microsoft Edge and [ProVerif 2.05](https://bblanche.gitlabpages.inria.fr/proverif/). Use your own trusted ProVerif installation. The tested Windows executable has SHA-256 `702273912616a46919d5a2ecd0c5465cffdea9ff66296171d44d01d1700b8894`. Installations can differ. The experiments used an external OpenSSL 3.5.8 libcrypto-3-x64.dll whose digest appears in the [dependency inventory](history/Quantum-Ghost-QGF4/credits/inventory.json). Set `QGF_LIBCRYPTO` to a trusted absolute path to match the measured signing provider. Omitting it uses pqcrypto for SLH-DSA and can materially change timing.

Set the environment variable `QGO_PROVERIF` to the absolute path of proverif.exe. If Edge is elsewhere, set `QGC_EDGE` to its absolute path. From the repository root run the following in PowerShell. Use fresh sibling directories. Registry access is required for installation. No account, external authenticator, server or active browser profile is required for the synthetic tests.

~~~powershell
$ErrorActionPreference = 'Stop'
if (-not $env:QGC_EDGE) { $env:QGC_EDGE = 'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe' }
if (-not (Test-Path -LiteralPath $env:QGO_PROVERIF)) { throw 'Set QGO_PROVERIF' }
$env:PYTHONDONTWRITEBYTECODE = '1'
$env:PYTHONPATH = ''
$env:NODE_PATH = ''
$env:QGF_DEPS = ''
python -m venv ../experiment-env
if ($LASTEXITCODE) { throw 'venv' }
$python = (Resolve-Path ../experiment-env/Scripts/python.exe).Path
& $python -m pip install --no-cache-dir --require-hashes --only-binary=:all: -r requirements.txt
if ($LASTEXITCODE) { throw 'pip' }
npm ci --cache ../experiment-npm --ignore-scripts --no-audit --no-fund
if ($LASTEXITCODE) { throw 'npm' }
& $python -B reproduce.py --out ../experiment-results --proverif $env:QGO_PROVERIF
if ($LASTEXITCODE) { throw 'experiment' }
~~~

The runner uses virtual CTAP2 credentials and disposable databases. It deliberately terminates four child processes. It should finish with two median measurements. All six result files and their logs remain outside the repository. The tests take several minutes. Only if the entire run succeeds, compare the new series with the archived evidence using `python -B audit.py ../experiment-results`.

To audit only the included data, run `python -B audit.py` from an unmodified extraction with CPython 3.13. It needs no third-party packages. Compare the ZIP with a trusted SHA-256 value first. The local manifest is unsigned. A passing audit checks saved assertions and byte counts. It cannot authenticate the publisher.

## Repository map

- [Protocol](protocol) contains the final implementations, [public vector](protocol/object-vector.json), [model](protocol/release.pv) and tests. The low-level harness exposes synthetic testing interfaces and must remain private to a trusted caller.
- [Plan](PLAN.md) and [evidence](evidence) record the scope and the results.
- [Earlier protocols](history/live/README.md) preserve QGP/1, QGL1, QGL2, QGC1, QGF1 and QGF2 from the published research snapshot. [QGF4](history/Quantum-Ghost-QGF4/README.md) includes the QGF2.1 and QGF2.2 control. Those historical examples have different rules and known limitations. They are never automatic fallbacks.
- [Third-party notices](CREDITS.md) separate project authorship from the original algorithm designers and software maintainers. Visible project credit is appreciated. The MIT license has no extra condition.
