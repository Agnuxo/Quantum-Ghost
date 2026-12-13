# Reproducing the QGL2 supplement

[Results, assumptions and unresolved questions](REPORT.md) · [QGL2 specification](../SPEC.md) · [Security policy](../SECURITY.md)

These are research fixtures for disposable data. Keep the driver, control pipes, signing processes and enrollment inputs private. The original QGL2 wire format stays unchanged. The alternative padding format requires explicit opt-in by every participant.

## Inspect without running a peer

Run these commands from the repository root in an unmodified checkout. Both use the Python standard library. The top-level hash manifest is unsigned. The supplement checker recomputes payload hashes, the record schedule, routing totals, expected denials and the revocation statistics. It also checks the symbolic result inventory and model digest. Inspecting archived results does not execute the verifier.

~~~sh
python -B tools/verify.py
python -B assurance/verify.py
~~~

## Replay locally

The test host used Windows x86-64, CPython 3.13, cryptography 51.0.1, Go 1.27.5, Cloudflare CIRCL 1.6.5 and ProVerif 2.05. Use an external Python environment with the [repository requirements](../requirements.txt). Obtain [Go](https://go.dev/dl/) and [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) through trusted channels and verify their distributions. On first build Go needs the pinned modules described in [go.mod](recipient/go.mod) and [go.sum](recipient/go.sum). Their source licenses remain with the upstream projects. No compiler or compiled executable ships in this release.

Supply a **new output directory outside the checkout** and the path to the ProVerif 2.05 executable. Do not use optimization flags that disable checks. On a POSIX shell, for example, replace the last argument with the actual installation path.

~~~sh
python -B assurance/verify.py ../qgl-supplement-run /opt/proverif2.05/proverif
~~~

The driver verifies modules, runs Go vet, builds role B, runs both formats, compares all local outcomes to the archives, executes 40 local retirements and a delay control, and checks the ProVerif results and five weakened variants. Timing is allowed to vary. It starts child processes and writes SQLite files under the output directory. Set appropriate local resource limits. A full pass on one machine does not repeat the two-machine observation or the provider probe.

The two original models and the separate Python and JavaScript matrix have their own [reproduction procedure](../quorum/README.md).

## Repeat the two-machine run

Use an authorized second machine with an authenticated SSH host key already pinned. Build a Linux AMD64 Go binary from `assurance/recipient`. For the archived run the cross-build used `GOOS=linux`, `GOARCH=amd64`, `CGO_ENABLED=0` and `go build -trimpath`. The transferred executable's SHA-256 was `db72eb1a46d3fb2e76f469e81fff6a193c7194aec72a5fdcfc84f08b39885939`. Build metadata can differ across toolchains. Compare the copy on the server against your own local build. Use a private directory on the test machine with execute permission for its owner. No service needs to listen on a new port.

The example assumes a preconfigured OpenSSH alias named `test-receiver` and a private executable at the absolute path shown. Supply your own values. The controller runs one fresh remote process for each test. The remote binary generates its own ephemeral transport key. Do not forward credentials or use a production account.

~~~sh
python -B assurance/interop.py /opt/test/qgl-receiver ../second-host.json --ssh test-receiver
~~~

To validate the new file from the repository root, compare its timing-independent contents with the local archive.

~~~sh
python -B -c "from pathlib import Path; from assurance.verify import transcript,DATA; a=transcript(Path('../second-host.json'),True); b=transcript(DATA/'local.json',False); print('Matched' if a==b else 'Mismatch'); raise SystemExit(int(a!=b))"
~~~

The SSH session transports lab control commands in addition to the opaque protocol traffic. Avoid logging its contents. The same owner controlled both machines in the recorded experiment.

## Repeat the platform observation

On Windows, inspect [platform.ps1](platform.ps1) before running it with PowerShell. It asks the provider for advertised signature algorithms only if opening the provider succeeds. It does not enumerate keys. Even a successful enumeration would leave key generation, non-exportability, attestation and operational approval policy untested.

## Render the plot

[traffic.py](traffic.py) uses Pillow 10.4.0 with a regular and a bold TrueType font. For an optional rerender, supply an existing empty output folder and two local font paths, in that order. The archived illustration used Segoe UI. The font files are not included. The [static plot](traffic.png) and [animation](traffic.gif) visualize the same generated record lengths.

Francisco Angulo de Lafuente · [ORCID](https://orcid.org/0009-0001-1634-7063) · [MIT](../LICENSE)
