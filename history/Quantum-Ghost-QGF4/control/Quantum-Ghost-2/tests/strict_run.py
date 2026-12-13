"""Single full strict transfer with all page approvals. MIT."""

import sys, json, time, tracemalloc, hashlib, tempfile
from pathlib import Path
from contextlib import ExitStack
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "performance"), str(ROOT / "stream")]
from strict import transfer
from files import require, fingerprint
from enrolled import Lab
from suite import backend_name


def sample_file(path, mib):
    with open(path, "xb") as fd:
        unit = bytes(range(256)) * 4096
        for i in range(mib):
            fd.write(i.to_bytes(4, "big") + unit[4:])
    return fingerprint(path)


def run(dest, size=1):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        p = Path(tmp)
        f = p / "input"
        expected = sample_file(f, size)
        lab = Lab(p, stack)

        def record(i, n):
            if i % 16 == 0 or i == n:
                print(i, n, round(perf_counter() - start, 1), flush=True)

        tracemalloc.start()
        start = perf_counter()
        row = transfer(
            lab, f, p / "output", lambda *args: True, expected, progress=record
        )
        row["full_seconds"] = perf_counter() - start
        row["python_peak"] = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        require(fingerprint(p / "output") == expected)
        row.update(
            backend=backend_name,
            plan=hashlib.sha256((ROOT / "PLAN.md").read_bytes()).hexdigest(),
        )
        with open(dest, "x") as fh:
            json.dump(row, fh, indent=2)
        print(row, flush=True)


if __name__ == "__main__":
    run(sys.argv[1])
