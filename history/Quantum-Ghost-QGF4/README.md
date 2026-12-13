# Quantum Ghost Live · QGF4

**Strict page release across two durable request records**  
Francisco Angulo de Lafuente · [ORCID 0009-0001-1634-7063](https://orcid.org/0009-0001-1634-7063) · [MIT](LICENSE) · Research profile 4.0.0-research.1

[Findings](REPORT.md) · [Protocol](CONTRACT.md) · [Prespecified study](PLAN.md) · [Credits and origin](CREDITS.md) · [Reuse checklist](REUSE.md) · [Evidence](evidence)

![Four steps from a file request to publication](figures/flow.gif)

QGF4 integrates the QGF2.1 strict page path with the QGF2.2 selected pair and retry policy. Two persistent records track each stable file token. Every page still receives a fresh cryptographic exchange and an approval decision. A replacement needs new consent and fresh credentials. A caller cannot silently switch to a whole-file grant.

**Research only.** Use disposable test data. The laboratory can simulate every authority, including consent, enrollment and both records. It provides no remote service or hardware guarantee. The host can see the data. A signed opaque intent in QG22 does not let a peer independently verify host enforcement. This work is separate from the observer project.

## What happens if a database goes back in time?

![Outcomes for all four pairs of local snapshot choices](figures/restore.gif)

At least one request record must remain intact for the tested defense against replay after restoration. Rewinding both records allowed a second authorization under the same token. See the [complete assumptions](SECURITY.md) before interpreting the measurements.

## Verify the archived results

Run from the root of the extracted archive with CPython 3.13. The stored checks need no third-party package. Confirm the outer ZIP digest against a separately trusted source first. A local checksum list is unsigned.

~~~text
python -B verify.py
~~~

The verifier checks the file inventory, the long strict trial and the attribution records. It recalculates all six matched comparisons and the separate storage study, recomputes the finite abstraction and tests twelve deliberate evidence errors in temporary copies. Run it in an unmodified extraction. It excludes Python cache directories and the optional top-level node_modules installation. If present, the two copied npm metadata files must match the pinned originals. It does not rerun live cryptography. The [evidence map](EVIDENCE.md) and [review history](AMENDMENT.md) identify all three revisions. The [frozen control](control/Quantum-Ghost-2/README.md) contains historical profiles. Do not select their optional file-wide mode for QGF4.

## Reproduce the experiments

The tested Windows x86-64 build used Python 3.13.7, Node.js 22.18.0, SQLite 3.50.4, ProVerif 2.05 and an optional trusted OpenSSL 3.5.8 provider for SLH-DSA signing. The [four wheel hashes](credits/requirements-win64.txt) pin this Windows environment. Other platforms require separate checks. Always use trusted native libraries, a private scratch directory and a local filesystem supporting hard links. Run npm from the source root to allow Node to resolve the two inherited implementations against the same packages.

~~~powershell
python -m venv ../qgf4-env
$python = (Resolve-Path ../qgf4-env/Scripts/python.exe).Path
& $python -m pip install --only-binary=:all: --require-hashes -r credits/requirements-win64.txt
Copy-Item control/Quantum-Ghost-2/selected/package.json,control/Quantum-Ghost-2/selected/package-lock.json -Destination .
npm ci --ignore-scripts --no-fund --no-audit
$env:QGF_PYTHON = $python
$env:QGF_LIBCRYPTO = 'C:\trusted\openssl\libcrypto-3-x64.dll'
$pv = 'C:\trusted\proverif.exe'
& $python -B demo.py
& $python -B tests/reproduce.py --out ../fresh-qgf4 --proverif $pv --parent --storage --long
& $python -B verify.py --fresh ../fresh-qgf4
~~~

The supplied paths for native tools are examples. Omitting QGF_LIBCRYPTO selects the inherited pqcrypto signing backend and changes timing comparability. Use a new results directory outside the package. Omit --long for a shorter check, --storage to skip additional timed journal comparisons, or --parent to skip the live historical regression suite. The regular run still exercises forced process exits in temporary child processes, new consent decisions and file replacement controls. Compare latencies only on a documented workload. The new two-page [host-context vector](vectors/context.json) is independently computed by [Python](vectors/check.py) and [Node](vectors/check.mjs). Only Python implements the full QGF4 host.

## Source and credits

The original contributions here are the host policy, integration, specification and experiments. Preserve the [author and upstream attribution](CREDITS.md), [notice inventory](credits/inventory.json) and applicable license terms. The [citation file](CITATION.cff) describes this research artifact. The separate, optional [archive checker](credits/check_archives.py) reads local package archives without installing them. Supply the four named wheels and the three original npm tarballs listed in the [inventory](credits/inventory.json) in a single directory. Keep their original filenames. To check a matching libcrypto binary by digest as well, add --libcrypto followed by its path. No network access is required.

~~~text
python -B credits/check_archives.py ../original-archives
~~~

Project contributions are offered at no charge under MIT. There is no registration or telemetry. No external authority endorses the project.

To reproduce the teaching diagrams in a scratch copy, run `python figures/plot.py REGULAR.ttf BOLD.ttf` using compatible TrueType fonts and Pillow. Changing a generated file changes the manifest.
