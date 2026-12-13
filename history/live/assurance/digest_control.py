"""Negative control for the digest comparison. MIT. Francisco Angulo de Lafuente.
Build a disposable variant that changes the first recovered payload byte before hashing.
The original source, signed inputs, envelope and test vectors remain unchanged.
"""

from pathlib import Path
import tempfile
import json
from contextlib import ExitStack
import subprocess
import sys
import os
from interop import Test, check


def run(output):
    base = Path(__file__).parent / "recipient"
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        folder = Path(tmp)
        for name in ("go.mod", "go.sum", "channel.go"):
            (folder / name).write_bytes((base / name).read_bytes())
        src = (base / "main.go").read_text()
        line = "return h(plain[4 : 4+n])"
        check(src.count(line) == 1, "digest mutation site")
        changed = src.replace(line, "plain[4] ^= 1\n\t" + line)
        (folder / "main.go").write_bytes(changed.encode())
        binary = folder / ("changed.exe" if os.name == "nt" else "changed")
        subprocess.run(
            ["go", "build", "-mod=readonly", "-trimpath", "-o", str(binary), "."],
            cwd=folder,
            check=True,
            timeout=240,
        )
        report = {}
        for profile in ("QGL2", "fixed128"):
            with ExitStack() as stack:
                lab = Test([str(binary)], stack, profile == "fixed128")
                try:
                    lab.exercise("12", 31, None)
                except ValueError as exc:
                    check(str(exc) == "wrong digest", "unexpected stage")
                    report[profile] = "changed first recovered byte detected"
                else:
                    raise ValueError("Digest comparison accepted a changed payload")
        with output.open("x") as f:
            json.dump(report, f, indent=2)
        print("PASS output mutation detected for both profiles")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
