# Quantum Ghost Live · QGF2.1 and QGF2.2

**Francisco Angulo de Lafuente** · [ORCID 0009-0001-1634-7063](https://orcid.org/0009-0001-1634-7063) · [MIT](LICENSE) · Research supplement

[Results](REPORT.md) · [Protocol](CONTRACT.md) · [Plan](PLAN.md) · [Threat boundary](SECURITY.md) · [Evidence](evidence) · [Original release](https://gitlab.com/lareliquia.angulo/quantum-ghost-live/-/releases/v1.0.0-research.5)

![QGF2 witness requirements and QG22 selection](figures/quorum.gif)

This independent supplement leaves research.5 and the parallel QGF3 project untouched. It preserves the original 4,092-byte approval unit by default. QGF2.1 provides a bounded-memory file path. QGF2.2 enrolls two authorized witnesses from a roster of three before opening any link. Losing a selected witness blocks that attempt. A separate [local coordinator](selected/gate.py) can replace the pair under a fresh authorization before the final grant request.

**Use only disposable test data.** The host simulates consent and trust domains. This is a protocol laboratory with two wire implementations. It provides no live authentication service.

## Which authorization does the file require?

![Strict page approvals compared with a single atomic file decision](figures/file.gif)

Use strict pages when individual approvals, revocation between pages or separate per-page exchanges matter. The opt-in file experiment changes the protected unit and releases a file descriptor once. Never downgrade a page policy into that mode to meet a speed target. See the [static quorum](figures/quorum.png) and [static file comparison](figures/file.png).

## Audit the supplied observations

Run from the root of this folder using Python 3.13. No third-party package is needed to audit the stored observations.

~~~text
python -B verify.py
~~~

The audit checks unsigned SHA-256 digests, the 53 frozen control entries, both archived QGF2 evidence sets, the two timing series and their resampling intervals, byte ledgers, file lengths, payload digests, availability matrix, policy cases, interoperability and symbolic outputs. Hashes detect inconsistent copies. Authenticate the distribution separately.

## Run fresh tests

The measured environment used Windows x86-64, Python 3.13.7, Node.js 22.18.0, cryptography 51.0.1, pqcrypto 1.0.0, OpenSSL 3.5.8 and ProVerif 2.05. Use an isolated environment, the pinned dependencies and paths to trusted local binaries. Loading libcrypto executes native code. Complete reproduction uses CPU only. The repository does not ship executables or installed dependencies.

~~~powershell
python -m venv ../qg-env
$python = (Resolve-Path ../qg-env/Scripts/python.exe).Path
& $python -m pip install --only-binary=:all: -r performance/requirements.txt
npm ci --prefix performance --ignore-scripts --no-fund --no-audit
npm ci --prefix selected --ignore-scripts --no-fund --no-audit
$env:QGF_LIBCRYPTO = 'C:\trusted\openssl\libcrypto-3-x64.dll'
$pv = 'C:\trusted\proverif.exe'
& $python -B demo.py
& $python -B demo.py --pair 13
& $python -B demo.py --pair 23 --atomic-file --bytes 1048576
& $python -B tests/reproduce.py --out ../fresh-qg --proverif $pv --long
& $python -B verify.py --fresh ../fresh-qg
~~~

Each output path must be new and outside the source tree. The local filesystem must support hard links and private staging directories. Use a protected local temporary directory. The long option performs two 1 MiB synthetic transfers with 257 separate page decisions each, one on the original engine and one on the selected engine. Omit it for both paired timings and functional checks without that long control. Use --checks-only for functional tests alone. Timings are intentionally variable. Do not run competing benchmarks. The signer defaults to pqcrypto when QGF_LIBCRYPTO is absent. Timing comparisons published here use the explicitly selected native provider. The original QGF2 performance subdirectory is a frozen control. Use its upstream release for the earlier full project and QGF1 experiments.

## Source and data guide

| Question | Source |
|---|---|
| Can an input change between page approvals? | [Strict transfer](stream/strict.py) and [file tests](tests/files_check.py) |
| What if a selected witness disconnects? | [Dispatch](selected/gate.py), [matrix](tests/availability.py), [transition tests](tests/dispatch.py), [restart](tests/restart.py), [sole witnesses](tests/single.py) |
| What authenticates membership? | [Enrollment and journals](selected/policy.py), [Python roles](selected/parties.py), [JavaScript roles](selected/parties.mjs) |
| What happens on a family disclosure? | [Controls](selected/controls.py) and [sender boundary](tests/views.py) |
| How does the file profile work? | [Python record code](stream/atomic_file.py), [public examples](stream/file-vector.json), [Node oracle](stream/file-vector.mjs) |
| How were measurements obtained? | [Driver](tests/measure.py), [strict control](tests/strict_run.py), [paired data](evidence/clean/measure.json) |
| Which claims were modeled? | [ProVerif source](formal/release.pv) and [mutation tests](formal/symbolic.py) |

The initial and clean directories record an initial series and a clean replay. The initial strict timing preceded the final encrypted scratch design. The initial file controls were rerun after adding a source-change check. The initial membership trials preceded the final local-journal identity guard. The clean replay uses the final cryptographic sources. The [supplemental checks](evidence/postreview) cover the updated coordinator, retries after a ledger reopen, enrollment and disconnect timing, a strict QG22 run, the mutated-page consent boundary and the sender's access to G. No negative result authorizes weakening a check.

To regenerate the illustrations with Pillow and local TrueType fonts in a scratch copy, run the following command. Changing generated files invalidates the supplied manifest.

~~~text
python figures/plot.py path/to/regular.ttf path/to/bold.ttf
~~~

The MIT license covers the original project contributions. A visible author credit is appreciated. Dependencies retain their own licenses. Python uses cryptography and pqcrypto. Node uses the Noble post-quantum, curves and hashes packages. OpenSSL is external. ProVerif is external. No third-party approval or security certification is implied.
