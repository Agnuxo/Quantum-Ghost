# Reproduce the QGC1 research profile

[Study](REPORT.md) · [Local plan](PLAN.md) · [Protocol contract](CONTRACT.md) · [Source and results](results/) · [Previous release](../assurance/README.md)

Francisco Angulo de Lafuente · [ORCID](https://orcid.org/0009-0001-1634-7063) · [MIT](../LICENSE)

Use disposable fixtures only. There are no production endpoints. The lab emulates the enrollment and consent authorities. The control process has privileged access to the primary role credentials in this experiment. Keep the driver, control pipes and journals inside the test environment.

## Inspect without external dependencies

Use a clean checkout. Run commands from the repository root with CPython 3.13. The first command checks the unsigned file manifest. The second audits both archived topologies, object hashes, order statistics, denial counts, finite model and symbolic outputs.

~~~sh
python -B tools/verify.py
python -B recovery/verify.py
~~~

## Fresh local run

Use an external environment with [the pinned Python packages](../requirements.txt), Go 1.27.5, ProVerif 2.05 and the [pinned Go dependencies](keeper/go.mod). Go may download dependencies during the first build. Use a new output directory outside the checkout. The following example uses a POSIX shell and a placeholder path for the verifier.

~~~sh
python -B recovery/verify.py --out ../qgc-run --proverif /opt/proverif2.05/proverif
~~~

The lab builds the Go custodian, runs Go vet, checks the finite distribution calculation, exercises authorization and recovery controls, reruns the local timing series and rechecks both symbolic models with their weakened variants. It compares all invariant outcomes to the archives. Timing values may change. The two-machine and WebAuthn observations remain archived unless you explicitly repeat them.

## Optional browser check

The recorded test used the Edge Chromium engine, Playwright 1.62.1 and python-fido2 2.3.0. Use the same external environment. Install the pinned wheel with the other Python requirements already satisfied. Install the locked Playwright development dependency in a scratch directory away from the release. Set NODE_PATH to that directory's node_modules and QGC_EDGE to the browser executable or install the corresponding Playwright Chromium engine. The commands below use PowerShell in a Windows checkout. Adapt the executable paths to the test machine.

~~~powershell
python -m pip install --no-deps --require-hashes -r recovery/web-requirements.txt
New-Item -ItemType Directory ../browser-tools
Copy-Item base/package.json,base/package-lock.json ../browser-tools/
npm ci --prefix ../browser-tools --ignore-scripts
$env:NODE_PATH = (Resolve-Path ../browser-tools/node_modules).Path
$env:QGC_EDGE = "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
python -B recovery/verify.py --out ../qgc-browser-run --proverif C:/tools/proverif.exe --browser
~~~

The test launches a new headless profile and intercepts the reserved test origin. It uses a virtual authenticator, a generated test identity and no existing passkey. The [server-side gate](user_gate.py) requires a verified assertion for each issued permit. [The browser adapter](virtual.cjs) is lab-only. No WebAuthn account or physical key should be enrolled in this harness.

## Optional second machine

The archived run used a Windows controller, an authorized Debian 13 AMD64 test host, a preconfigured SSH alias with pinned host identity and user systemd services. Build the keeper from its own directory. On Windows PowerShell, use a separate shell for the cross-build.

~~~powershell
Push-Location recovery/keeper
$env:GOOS = "linux"
$env:GOARCH = "amd64"
$env:CGO_ENABLED = "0"
go build -trimpath -o ../../../custodian .
Pop-Location
~~~

Transfer only the test executable to a private location on the authorized host and check its hash before execution. The corrected Linux binary's SHA-256 was `0fac08445f6aedd3beeb3076af47508d9aa585d9085b4895d46cd6dbdbf431ba`. Compiler, version-control metadata and toolchain differences can change the binary. Verify the transferred file against your own build. Give only the owner execution access. No external service or additional listening port is needed.

In a local shell, substitute your own approved alias and server path. Each operation starts five transient processes. The default experiment uses 30 ordinary retirement trials, one held notice, nine primary deliveries and three post-retirement deliveries. Each process has a 100-second systemd runtime limit. A missing reply or SSH error invalidates the run.

~~~sh
python -B recovery/lab.py /opt/test/custodian ../remote-run.json --ssh test-receiver --trials 30
python -B -c "from pathlib import Path; from recovery.verify import trace,DATA; a=trace(Path('../remote-run.json'),True); b=trace(DATA/'local.json',False); print('Matched' if a==b else 'Mismatch'); raise SystemExit(int(a!=b))"
~~~

The [private transport](pipe_client.py) starts each custodian through the SSH control connection. Keep declared roles under independent administrative custody for any future trust-domain experiment. The presence of two systems alone does not meet that criterion.

## Interpreting the results

The [symbolic checks](symbolic.py) and [combined checks](combined.py) establish properties of specific idealizations. The [inconclusive variants](inconclusive/) are provided for follow-up and excluded from the automated pass count. The [sharing calculation](sharing.py) is exact for its retained-factor model. The lab cannot establish independent identity, deletion of all copies or a proof of computational security.

[The animated measurements](retirement.gif) and [still figure](retirement.png) show the identical-grant trial series used in the report. To render them again, run plot.py with an external output folder, a regular font path and a bold font path. The original used Pillow 10.4.0 and Segoe UI. Font files are excluded.

The original Git history, Python and JavaScript experiments, film and research.2 results are preserved. No new browser compatibility matrix is claimed.
