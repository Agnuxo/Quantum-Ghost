# Reproduce the release

Use an isolated working copy and disposable objects. No third-party service, authentication account or GPU is required. The in-band interface accepts at most 16,000 plaintext bytes. The supplementary detached check works in memory up to 64 MiB and needs space for multiple simultaneous buffers.

## Quick path

Use CPython 3.13 and Node.js 22.18 with the package root as the working directory. Use a virtual environment outside the package. SHA-256 files are unsigned. Compare the ZIP digest obtained separately before executing code.

```sh
python -B tools/verify.py
python -m venv ../qgl-venv
```

Activate the environment for this shell or call its python binary directly. From PowerShell use the interpreter at `../qgl-venv/Scripts/python.exe`. POSIX hosts use `../qgl-venv/bin/python`.

```sh
python -m pip install -r requirements.txt
python -m pip check
python -B tools/reproduce.py ../qgl-run-01
```

The last argument must be a new directory. The command recomputes the physical model on CPU, compares the four-profile population, checks the exact game certificate, runs the software tests and negative controls, verifies the archived matrix and launches a fresh Node-to-Python test. It does not download browsers. On a different processor or numerical library the raw floating-point digest may differ. The exact integer checks and per-cell tolerance still apply. The verified release environment produced identical raw CSV bytes.

For individual checks use the following commands. The first command works with the standard library only. Use `python -B` to avoid bytecode in the release tree.

```sh
python -B physics/verify.py evidence/physics
python -B physics/study.py ../qgl-population-01
python -B physics/verify.py ../qgl-population-01
python -B python/example.py
python -B tests/test_live.py
node --test tests/local.mjs
python -B tests/lifecycle.py
python -B tests/custody.py
python -B tests/detached.py
python -B tests/vector.py
node tests/vector.mjs
python -B tools/matrix.py
python -B tools/audit.py
```

## Browser and Python placement matrix

The production of new test data uses Playwright as an optional dev dependency. Run from a fresh extraction. Use pinned dev dependencies and temporary browser profiles. The included QGP bundles work without npm installation for the ordinary Node checks. The command below installs only dependencies in the base folder. The browser command downloads isolated test binaries. Use the same PLAYWRIGHT_BROWSERS_PATH during installation and tests if overriding the default. Keep browser caches outside the package.

```sh
npm ci --prefix base --ignore-scripts --no-audit --no-fund
node base/node_modules/playwright/cli.js install chromium firefox webkit
```

Set `QGL_PYTHON` to the Python interpreter containing the native dependencies. The default is python. `QGL_PLAYWRIGHT` optionally selects an absolute Playwright package directory. The driver also accepts `QGL_CHROMIUM` for a local Chromium browser binary. The recorded Chromium-engine run used Microsoft Edge. Use these commands for one host in PowerShell.

```powershell
$env:QGL_ENGINES = 'node,chromium,firefox,webkit'
$env:QGL_ROLES = 'A,B,W,ALL'
$env:QGL_PYTHON = (Resolve-Path ../qgl-venv/Scripts/python.exe).Path
$env:QGL_OUT = '../new-matrix/windows'
node tests/interop.mjs
```

Create the parent output folder first. Leave the final subdirectory absent. On a Linux host use its Python and select A,B,W only. The ALL rows are JavaScript-only and need only be counted once. To route to WSL, set QGL_PYTHON to wsl.exe and QGL_ARGS to a JSON array containing the WSL arguments through the absolute Linux path of tests/peer.py. It replaces the default Python argument list. A Linux 3.10 Python peer needs the file base/requirements.txt rather than the numerical environment for Python 3.13. Set QGL_OUT to the linux child in the same parent. The browser contexts always run on the host executing Node. The browser origin qgl.invalid is intercepted by the test and only local modules are served.

```sh
python -B tools/matrix.py ../new-matrix
python -B tools/audit.py ../new-matrix
```

The driver runs three fresh successes per placement, followed by six controls. It writes one row file for each completed placement and an index of digests. The archival evidence/windows and evidence/linux series used tests/interop-initial.mjs. A second series in evidence/audit used tests/interop.mjs with additional observation of the step, operation and role of each rejection. Reported counts refer to a single complete series. A partial logging attempt is recorded separately and excluded. Never combine the repetitions to inflate coverage.

## Check the data trail

- research/registration.json and research/lock.json hold the local preregistration. The CID identifies an offline raw block with SHA-256. No public registration is claimed.
- evidence/physics contains the environment, raw 1,024-row population and receipt. Columns for distances are populated for the ideal profile only. Both encoded values are compared per row. The original summary uses theoretical zeros after tolerance checks. The later evidence/audit/numeric.json reports observed extrema directly.
- evidence/regression contains native test output, state model, matrix summary and run digests. Key bytes and identity seeds in tests/vector.json are public fixtures only.
- evidence/audit contains a separate instrumented matrix, release-loss controls and measured extrema. The corrective checks supplement the frozen experiment. They do not change its metric.
- The inherited MIT quantum.py module is from Quantum-Ghost-Key-1.0.0-Private-Audit.zip, SHA-256 4392e53948c16bd5b14f2640d7b00f13b775662026bb847f99733589989c8c39. The prior retained-messenger study was Ghost-Register-Study.zip, SHA-256 2720d1cff3585229a6441d3ec4a996ca7d961ccc3aa2ad97aa760823ab807359. Its original note is included.
- The base specification, signed-message algorithms, JavaScript distribution and Python qgp.py are from Quantum-Ghost-Protocol-0.1.0.zip, SHA-256 807268c7a6bc0594ae4da74a96fdc4cbfda643060104b2c0c47c1d51ded5f02f. This kit carries a subset of that release. Its package scripts for the earlier full test suite are historical. Rebuild the two bundles in a disposable copy using `node base/tools/build.mjs` after the pinned npm install.

The report PDF is an editorial rendering of research/PAPER.md. The accompanying standalone LaTeX source was generated with Pandoc for XeLaTeX. The PDF and LaTeX are different layouts of the same article.


## Supplementary detached object check

The full command also compares a new run of tests/detached.py with [the recorded outcomes](../evidence/detached.json). It exercises eight transfers using fresh keys. Python handles the three protocol roles with scripted local approvals. Python and Node alternate encrypting and opening each detached object. Private local pipes carry synthetic test values across the language boundary. The 12 rejection cases per language include a changed tag with a recomputed outer hash. A JavaScript check also modifies caller buffers during asynchronous execution. These tests are separate from the browser matrix. They provide no benchmark for a device's available memory or its ability to erase copies.
