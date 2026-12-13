# Reproducing the QGF2 performance experiment

Francisco Angulo de Lafuente · [ORCID](https://orcid.org/0009-0001-1634-7063) · [MIT](../LICENSE)

[Report](REPORT.md) · [Contract](CONTRACT.md) · [Plan](PLAN.md) · [Results](results) · [Repeat](replication) · [Static figure](comparison.png)

This directory contains protocol fixtures for disposable local data. Run from the repository root. Start with the Python standard-library checks. They read the two archived runs and recompute frame totals, intervals, disclosure outcomes, coverage and model checks.

~~~text
python tools/verify.py
python performance/verify.py
~~~

## Fresh execution

The reference run used Windows x86-64, Python 3.13.7, Node.js 22.18.0, OpenSSL 3.5.8 and ProVerif 2.05. Install the pinned packages in an isolated environment. The full run also needs the adjacent diversity directory. For PowerShell, substitute absolute local paths to trusted binaries. Only use the native signer with a library and provider configuration you have independently authenticated. Loading a DLL executes native code.

~~~powershell
python -m venv ../qgf2-env
$python = (Resolve-Path ../qgf2-env/Scripts/python.exe).Path
& $python -m pip install --only-binary=:all: -r performance/requirements.txt
npm ci --prefix performance --ignore-scripts --no-fund --no-audit
& $python performance/vectors.py
node performance/vectors.mjs
$env:QGF_LIBCRYPTO = 'C:\trusted\openssl\libcrypto-3-x64.dll'
& $python performance/verify.py --out ../fresh-qgf2 --proverif 'C:\trusted\proverif.exe'
~~~

The output directory must be new and outside the checkout. The command keeps raw timings, comparison runs and test logs there. It checks outputs against fixed protocol invariants. Timings are expected to vary. Use a quiet machine for timing. The four-arm phase runs in sequence before concurrent functional checks. The measured plan is separate from the QGF1-compatible demonstration. To run that demonstration alone with the same environment, use the following command and a fresh output name.

~~~powershell
& $python performance/compatible.py ../compatible.json
~~~

Without QGF_LIBCRYPTO, QGF2 and its vectors use pqcrypto for SLH-DSA. The full comparison requires the explicit native provider. The [adapter](native.py) uses the [OpenSSL SLH-DSA interface](https://docs.openssl.org/3.5/man7/EVP_PKEY-SLH-DSA/) with [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) parameters. It creates a new context per signature and runs a startup cross-check with pqcrypto. Failure stops the run. There is no automatic algorithm or provider substitution after a failure. The compatibility runner configures the original QGF1 modules in an isolated interpreter.

## How to inspect the evidence

| Question | Entry points |
|---|---|
| What changed on the wire? | [Python](suite.py), [JavaScript](suite.mjs), [role transitions](parties.py), [JS roles](parties.mjs) |
| What did each role authorize? | [Enrollment and journals](policy.py), [operation](enrolled.py), [disclosure and policy controls](controls.py) |
| Are the two implementations interoperable? | [Mixed roles](exercise.py), [public disposable vector](vectors.json), [Python vector](vectors.py), [JS vector](vectors.mjs) |
| Can an authorized peer bypass an inner check? | [Peer cases](peer.py), [boundaries](boundaries.py), [regressions](regressions.py) |
| What is the effect of scheduling and fan-out? | [Matched timings](benchmark.py), [local storage test](transport.py), [QGF1 runner](compatible.py) |
| Which symbolic claims were exercised? | [Model](references.pv), [mutation driver](symbolic.py), [outputs](results/proof.json) |

Node uses a local Python worker for HQC. The two paths therefore share one HQC library. The vector publishes test-only opening material for one detached approval and a transport group. Never use it to create a credential. The original [QGF1 replication guide](../diversity/README.md) remains available.

To redraw the figure with Pillow installed, pass paths to regular and bold TrueType fonts. The command overwrites only the two generated figures in the chosen directory. To preserve the distribution manifest, use a scratch copy of the performance directory.

~~~text
python performance/plot.py performance path/to/regular.ttf path/to/bold.ttf
~~~
