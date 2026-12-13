"""Supplemental QG22 test of the original strict page policy over 1 MiB. MIT."""

import sys
import json
import hashlib
import tempfile
import tracemalloc
from contextlib import ExitStack
from time import perf_counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "selected"), str(ROOT / "stream")]
from strict import transfer
from files import require, fingerprint
from enrolled import Lab, Operation
from parties import H
from suite import MAGIC, backend_name


def run(dest):
    require(MAGIC == b"QG22")
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        p = Path(tmp)
        f = p / "input"
        with f.open("xb") as out:
            out.write(bytes(4) + (bytes(range(256)) * 4096)[4:])
        expected = fingerprint(f)
        pair = "13"
        lab = Lab(p, stack, available=pair)
        decisions = 0

        def approve(index, count, intent, *args):
            nonlocal decisions
            require(index == decisions and count == 257 and intent == expected)
            decisions += 1
            return True

        def factory(l, scope, nonce):
            return Operation(
                l, scope, nonce, seats=pair, intent=H(b"QG22/stream", nonce)
            )

        def record(i, n):
            if i % 16 == 0 or i == n:
                print(i, n, round(perf_counter() - start, 1), flush=True)

        tracemalloc.start()
        start = perf_counter()
        row = transfer(
            lab, f, p / "output", approve, expected, selected=factory, progress=record
        )
        row["full_seconds"] = perf_counter() - start
        row["python_peak"] = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        require(fingerprint(p / "output") == expected)
        require(row["sha384"] == expected.hex() and decisions == row["pages"] == 257)
        require(row["unicast"] == 768751 * decisions)
        require(row["enrollment"] + row["permit"] == 94181 * decisions)
        row.update(
            backend=backend_name,
            pair=pair,
            simulated_consents=decisions,
            supplemental=True,
            driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        )
        with open(dest, "x", encoding="utf-8") as fh:
            json.dump(row, fh, indent=2)
        print(row, flush=True)


if __name__ == "__main__":
    run(sys.argv[1])
