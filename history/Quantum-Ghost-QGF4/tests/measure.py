"""Prespecified paired QGF4 laboratory study. MIT."""

from pathlib import Path
import sys, json, statistics, random, time, tracemalloc, hashlib, platform

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from lab import fixture, execute, control, fingerprint, need, PAIRS
from suite import backend_name
from importlib.metadata import version


def trial(arm, n, pair):
    with fixture(n, pair) as (g, s, src, dst):
        start = time.perf_counter()
        if arm == "QG22":
            row = control(g, s, src, dst, pair)
            row["control"] = row.pop("enrollment") + row.pop("permit")
            row["single_copy"] = row.pop("routed")
        else:
            need(arm == "QGF4")
            row = execute(g, s, src, dst)
            need(
                row["attempts"] == row["consents"] == row["openings"] == s.count
                and row["signers"] == 4 * s.count
            )
        row["elapsed_ms"] = (time.perf_counter() - start) * 1000
        row["arm"] = arm
        row["pair"] = pair
        need(fingerprint(dst) == s.expected and row["sha384"] == s.expected.hex())
        need(
            row["unicast"] == 768751 * s.count
            and row["control"] == 94181 * s.count
            and row["single_copy"] == 456307 * s.count
        )
        return row


def summarize(blocks):
    out = {}
    for arm in ("QG22", "QGF4"):
        samples = [row[arm]["elapsed_ms"] for row in blocks]
        out[arm] = [min(samples), statistics.median(samples), max(samples)]
    diff = [row["QGF4"]["elapsed_ms"] - row["QG22"]["elapsed_ms"] for row in blocks]
    rng = random.Random(4422)
    res = sorted(
        statistics.median(rng.choices(diff, k=len(diff))) for _ in range(10000)
    )
    return dict(
        range_median_ms=out,
        paired_median_ms=statistics.median(diff),
        interval_ms=[res[249], res[9749]],
    )


def write(file, data):
    with file.open("x", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def run(target, large):
    meta = dict(
        plan=hashlib.sha256((ROOT / "PLAN.md").read_bytes()).hexdigest(),
        python=platform.python_version(),
        crypto=version("cryptography"),
        pqcrypto=version("pqcrypto"),
        backend=backend_name,
    )
    arms = ("QG22", "QGF4")
    warm = [trial(arm, 1, "12") for arm in arms]
    rows = []
    for i in range(12):
        pair = PAIRS[i % 3]
        n = (1, 1063, 4092)[(i + i // 3) % 3]
        row = {arm: trial(arm, n, pair) for arm in arms[:: 1 if i % 2 == 0 else -1]}
        rows.append(row)
        print("Matched", i + 1, flush=True)
    data = summarize(rows)
    write(target / "timing.json", dict(**meta, warm=warm, blocks=rows, summary=data))
    print(data, flush=True)
    if large:
        with fixture(1048576, "13") as (g, s, src, dst):
            called = 0
            start = time.perf_counter()

            def decide(d):
                nonlocal called
                need(d.index == called and d.pair == "13")
                called += 1
                if called % 16 == 0:
                    print(
                        "Strict",
                        called,
                        round(time.perf_counter() - start, 1),
                        flush=True,
                    )
                return True

            tracemalloc.start()
            row = execute(g, s, src, dst, consent=decide)
            row["python_peak"] = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            need(fingerprint(dst) == s.expected and row["sha384"] == s.expected.hex())
            need(
                called == row["attempts"] == row["consents"] == row["openings"] == 257
                and row["signers"] == 4 * 257
            )
            need(row["unicast"] == 768751 * 257 and row["control"] == 94181 * 257)
            write(target / "strict.json", dict(**meta, **row))
            print("Strict complete", row, flush=True)


if __name__ == "__main__":
    run(Path(sys.argv[1]), "--long" in sys.argv[2:])
