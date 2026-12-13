"""Interleaved matched CPU trials. Francisco Angulo de Lafuente. MIT."""

import sys, os, time, tempfile, platform, random, math, statistics, hashlib, json, subprocess
from contextlib import ExitStack
from pathlib import Path
from importlib.metadata import version

HERE = Path(__file__).resolve().parent
ARMS = ("QGF1", "grouped", "native", "parallel")
ORDER = ((0, 1, 3, 2), (1, 2, 0, 3), (2, 3, 1, 0), (3, 0, 2, 1))


def need(ok):
    if not ok:
        raise ValueError("trial mismatch")


def sample(arm, pair, size):
    if arm in ("QGF1", "grouped"):
        os.environ.pop("QGF_LIBCRYPTO", None)
    else:
        need(bool(os.getenv("QGF_LIBCRYPTO")))
    old = arm == "QGF1"
    if old:
        sys.path.insert(0, str(HERE.parent / "diversity"))
    import enrolled, suite
    from parties import H

    need(suite.MAGIC == (b"QGF1" if old else b"QGF2"))
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        extra = {} if old else {"workers": 4 if arm == "parallel" else 1}
        lab = enrolled.Lab(Path(tmp), stack, **extra)
        start = time.perf_counter_ns()
        op = enrolled.Operation(lab, stack)
        op.prepare(pair, size, consent=lambda *a: True)
        data = op.deliver()
        data["including_enrollment_ms"] = (time.perf_counter_ns() - start) / 1e6
        need(op.result == bytes((17 * i + 5) % 256 for i in range(size)))
        data.update(
            arm=arm,
            signer=getattr(suite, "backend_name", "pqcrypto"),
            frames=op.wire,
            scope=H(op.manifest, op.roles["B"].tx).hex(),
            enrollment=len(op.e.message) + len(op.sig),
            permit=len(op.permit)
            + len(enrolled.permit(op.e.domain, op.roles["B"].tx, op.z, op.limit)),
        )
        if old:
            data.update(unicast=data["routed"], attachments=[])
        return data


def summary(rows):
    rng = random.Random(7413)
    result = {}
    for arm in ARMS:
        a = [r[arm]["elapsed_ms"] for r in rows]
        ratios = [
            math.log(r["QGF1"]["elapsed_ms"] / r[arm]["elapsed_ms"]) for r in rows
        ]
        boot = sorted(
            math.exp(statistics.median(rng.choices(ratios, k=len(rows))))
            for _ in range(10000)
        )
        result[arm] = dict(
            median_ms=statistics.median(a),
            low_ms=min(a),
            high_ms=max(a),
            full_ms=statistics.median(r[arm]["including_enrollment_ms"] for r in rows),
            paired_speedup=math.exp(statistics.median(ratios)),
            interval=[boot[249], boot[9749]],
        )
    return result


def run(out):
    def one(j, pair, n):
        return json.loads(
            subprocess.check_output(
                [sys.executable, "-B", __file__, "sample", ARMS[j], pair, str(n)],
                timeout=100,
            )
        )

    from datetime import datetime, timezone

    t = datetime.now(timezone.utc).isoformat()
    plan = hashlib.sha256((HERE / "PLAN.md").read_bytes()).hexdigest()
    warm = [one(i, "12", 1) for i in range(4)]
    blocks = []
    for i in range(12):
        pair = ("12", "13", "23")[i % 3]
        n = (1, 1063, 4092)[(i + i // 3) % 3]
        row = {ARMS[j]: one(j, pair, n) for j in ORDER[i % 4]}
        need(len(set(v["digest"] for v in row.values())) == 1)
        blocks.append(row)
        print(i + 1, pair, n, [round(row[k]["elapsed_ms"]) for k in ARMS], flush=True)
    data = dict(
        plan_sha256=plan,
        start_utc=t,
        system=platform.system(),
        machine=platform.machine(),
        python=platform.python_version(),
        crypto=version("cryptography"),
        pqcrypto=version("pqcrypto"),
        workers=4,
        warmup=warm,
        blocks=blocks,
        summary=summary(blocks),
    )
    with out.open("x") as f:
        json.dump(data, f, indent=2)
    print(data["summary"])


if __name__ == "__main__":
    if sys.argv[1] == "sample":
        print(json.dumps(sample(sys.argv[2], sys.argv[3], int(sys.argv[4]))))
    else:
        run(Path(sys.argv[1]))
