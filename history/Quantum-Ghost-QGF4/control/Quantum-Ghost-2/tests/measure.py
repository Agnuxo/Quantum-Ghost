"""Interleaved matched trials. One fresh interpreter per operation. MIT."""

import sys, json, time, tempfile, platform, hashlib, random, statistics, math, subprocess, tracemalloc
from pathlib import Path
from contextlib import ExitStack
from time import perf_counter

root = Path(__file__).resolve().parents[1]
arms = ("performance", "selected")
pairs = ("12", "13", "23")


def check(ok):
    if not ok:
        raise ValueError("Invalid trial")


def trial(arm, pair, size, mode):
    check(arm in arms and pair in pairs)
    sys.path[:0] = [str(root / arm), str(root / "stream")]
    from enrolled import Operation, Lab
    from suite import backend_name, MAGIC
    from policy import permit
    from files import fingerprint
    from atomic_file import send_file
    import secrets
    from importlib.metadata import version

    check(MAGIC == (b"QG22" if arm == "selected" else b"QGF2"))
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        p = Path(tmp)
        extra = {} if arm == arms[0] else dict(available=pair)
        lab = Lab(p, stack, **extra)
        meta = dict(
            arm=arm,
            pair=pair,
            backend=backend_name,
            crypto=version("cryptography"),
            pqcrypto=version("pqcrypto"),
        )
        if mode == "file":
            source = p / "in"
            with source.open("xb") as f:
                unit = bytes(range(256)) * 4096
                for i in range(size):
                    f.write(i.to_bytes(4, "big") + unit[4:])
            expected = fingerprint(source)
            tracemalloc.start()
            row = send_file(
                lab,
                source,
                p / "output",
                p / "wire",
                expected=expected,
                unit="one-indivisible-file",
                seats=pair if extra else None,
                consent=lambda *args: True,
            )
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            check(fingerprint(p / "output") == expected)
            return dict(**row, **meta, python_peak=peak)
        check(mode == "page")
        data = bytes((17 * i + 5) % 256 for i in range(size))
        begin = perf_counter()
        if arm == arms[0]:
            op = Operation(lab, stack)
            op.prepare(pair, data=data, consent=lambda *a: True)
        else:
            op = Operation(lab, stack, seats=pair, intent=secrets.token_bytes(32))
            op.prepare(data=data, consent=lambda *a: True)
        row = op.deliver()
        full = (perf_counter() - begin) * 1000
        check(op.result == data and row["pair"] == pair and row["consent_count"] == 4)
        control = (
            len(op.sig)
            + len(op.e.message)
            + len(op.permit)
            + len(permit(op.e.domain, op.roles["B"].tx, op.z, op.limit))
        )
        return dict(
            **row,
            arm=arm,
            backend=backend_name,
            full_ms=full,
            control=control,
            frames=op.wire,
            domain=op.e.domain.hex()
        )


def summary(blocks):
    rng = random.Random(24311)
    result = {}
    for arm in arms:
        sample = [row[arm] for row in blocks]
        result[arm] = {}
        for metric in ("elapsed_ms", "full_ms", "handshake_ms"):
            obs = [x[metric] for x in sample]
            ratios = [math.log(r[arms[0]][metric] / r[arm][metric]) for r in blocks]
            boot = sorted(
                math.exp(statistics.median(rng.choices(ratios, k=len(ratios))))
                for i in range(10000)
            )
            result[arm][metric] = dict(
                median=statistics.median(obs),
                low=min(obs),
                high=max(obs),
                speedup=math.exp(statistics.median(ratios)),
                interval=[boot[249], boot[9749]],
            )
    return result


def run(output):
    def one(a, p, n, mode="page"):
        return json.loads(
            subprocess.check_output(
                [sys.executable, "-B", __file__, "sample", a, p, str(n), mode],
                timeout=300,
            )
        )

    report = dict(
        plan=hashlib.sha256((root / "PLAN.md").read_bytes()).hexdigest(),
        python=platform.python_version(),
        system=platform.system(),
        machine=platform.machine(),
    )
    report["warmup"] = [one(a, "12", 1) for a in arms]
    rows = []
    for i in range(12):
        pair = pairs[i % 3]
        n = (1, 1063, 4092)[(i + i // 3) % 3]
        block = {a: one(a, pair, n) for a in arms[:: 1 if i % 2 == 0 else -1]}
        check(len({r["digest"] for r in block.values()}) == 1)
        rows.append(block)
        print(i + 1, pair, n, [round(block[k]["full_ms"]) for k in arms], flush=True)
    report["blocks"] = rows
    report["summary"] = summary(rows)
    report["files"] = []
    for i, pair in enumerate(pairs):
        for size in (1, 10, 100):
            for a in arms[:: 1 if (i + size) % 2 == 0 else -1]:
                sample = one(a, pair, size, "file")
                print(
                    a, size, round(sample["seconds"], 3), sample["unicast"], flush=True
                )
                report["files"].append(sample)
    with Path(output).open("x") as f:
        json.dump(report, f, indent=2)
    print("PASS 24 timed releases and 18 file transfers", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "sample":
        print(
            json.dumps(trial(sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5]))
        )
    else:
        run(sys.argv[1])
