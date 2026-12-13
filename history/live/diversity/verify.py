"""Audit QGF1 evidence and optionally reproduce trials outside the release. MIT. Francisco Angulo de Lafuente."""

import argparse, hashlib, itertools, json, os, statistics, subprocess, sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

HERE = Path(__file__).resolve().parent


def check(value, why):
    if not value:
        raise ValueError(why)


def audit(folder):
    def load(name):
        return json.loads((folder / (name + ".json")).read_bytes())

    a = load("interop")
    b = load("bench")
    c = load("controls")
    p = load("peers")
    check(
        len(a["positive"]) == 21
        and {(v["js_roles"], v["witnesses"]) for v in a["positive"]}
        == set(
            itertools.product(
                ("", "A", "B", "123", "A13", "B2", "AB123"), ("12", "13", "23")
            )
        ),
        "matrix",
    )
    for v in a["positive"]:
        data = bytes((17 * i + 5) % 256 for i in range(v["payload"]))
        check(
            v["bytes"] == 1034142 and hashlib.sha256(data).hexdigest() == v["sha256"],
            "content",
        )
    check(
        all(v["expected"] == v["observed"] for v in a["negative"]),
        "wrong rejection stage",
    )
    groups = [
        {v["case"] for v in a["negative"] if v["js"] == flag} for flag in (True, False)
    ]
    check(
        len(a["negative"]) == 184 and groups[0] == groups[1] and len(groups[1]) == 92,
        "negative coverage",
    )
    check(
        len(p) == 30
        and {(r["source"], r["change"], r["js"]) for r in p}
        == set(
            itertools.product("AB123", ("omit", "primary", "counter"), (True, False))
        ),
        "peer",
    )
    boundary = load("boundaries")
    check(
        len(boundary) == len(set(boundary)) == 32
        and "concurrent role call" in boundary,
        "serialized entry",
    )
    text = (folder / "regression.txt").read_text()
    check(text.count("Blocked ") == 17 and text.count("Passed ") == 2, "regression")
    check(
        len(c["denied"]) == 53 and all(v is True for v in c["denied"].values()),
        "controls",
    )
    check(
        [f["n"] for f in c["stream"]] == [4092, 4092, 1017]
        and all(f["generated"] == 1034142 for f in c["stream"]),
        "stream",
    )
    check(
        len(c["coalitions"]) == 32
        and sum(v["determines_G"] for v in c["coalitions"].values()) == 4,
        "coalitions",
    )
    loss = load("disclosure")

    def digest(name):
        return hashlib.sha256((HERE / name).read_bytes()).hexdigest()

    check(loss["model_sha256"] == digest("disclosure.pv"), "disclosure source")
    check(
        len(c["loss"]) == 16 and len({r["loss"] for r in c["loss"]}) == 16,
        "failure matrix",
    )
    for row in c["loss"]:
        subset = row["loss"]
        recover = set("LHX") <= set(subset)
        forge = set("LS") <= set(subset)
        check(
            row["record"] == row["object"] == recover
            and row["dual_signature"] == forge,
            "loss",
        )
        check(
            row["opened"] == [r for r, k in zip("AB12", "LHXX") if k in subset], "wraps"
        )
        lines = loss["results"][subset]
        check(
            len(lines) == 3
            and all(
                s.endswith("is false." if ok else "is true.")
                for s, ok in zip(lines, [recover, recover, forge])
            ),
            "ideal disclosure",
        )
    for name in ("tuple", "separate"):
        proof = load(name)
        check(proof["model_sha256"] == digest(name + ".pv"), "composition source")
        check(
            len(proof["baseline"]) == 8
            and all(v.endswith("is true.") for v in proof["baseline"][:-1])
            and proof["baseline"][-1].endswith("is false."),
            "reachability",
        )
        check(
            len(proof["controls"]) == 5
            and all(v.endswith("is false.") for v in proof["controls"].values())
            and proof["veto"].endswith("is true."),
            "weakened models",
        )
    check(len(b["pairs"]) == 9 and len(b["primitive_ms"]) == 21, "timings")
    for row, (pair, n) in zip(
        b["pairs"], itertools.product(("12", "13", "23"), (1, 1063, 4092))
    ):
        x, y = row["QGC1"], row["QGF1"]
        check(
            x["pair"] == y["pair"] == pair
            and x["n"] == y["n"] == n
            and x["digest"] == y["digest"],
            "paired content",
        )
        check(
            (x["generated"], x["routed"], y["generated"], y["routed"])
            == (134840, 121116, 1034142, 955780),
            "totals",
        )
        check(
            len(row["frames"]) == 49
            and sum(i for i, f in row["frames"] if f) == 955780
            and sum(i for i, f in row["frames"]) == 1034142,
            "ledger",
        )
        check(
            [row["enrollment"], row["permit"]] == [59060, 39087], "side channel sizes"
        )
    timeout = json.loads((HERE / "results/timeout.json").read_bytes())
    check(
        timeout["sha256"] == digest("composition.pv")
        and timeout["outcome"] == "inconclusive",
        "detailed candidate",
    )
    print(
        "Paired median ms",
        *[
            statistics.median(v[k]["elapsed_ms"] for v in b["pairs"])
            for k in ("QGC1", "QGF1")
        ],
        flush=True
    )
    print("PASS QGF1 evidence", flush=True)


def reproduce(out, pv):
    out.mkdir(parents=True)

    def task(name, *args, cwd=HERE):
        result = subprocess.run(
            args,
            cwd=cwd,
            timeout=1800,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        (out / (name + ".txt")).write_bytes(result.stdout.replace(b"\r\n", b"\n"))
        result.check_returncode()
        print("PASS", name, flush=True)

    def py(name, filename, *args):
        task(
            name, sys.executable, "-B", filename + ".py", *args, out / (name + ".json")
        )

    keeper = out / ("keeper.exe" if os.name == "nt" else "keeper")
    task(
        "build",
        "go",
        "build",
        "-mod=readonly",
        "-trimpath",
        "-o",
        keeper,
        ".",
        cwd=HERE.parent / "recovery" / "keeper",
    )
    task("vector-python", sys.executable, "-B", "vectors.py")
    task("vector-node", "node", "vectors.mjs")
    py("bench", "benchmark", keeper)
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [
            pool.submit(py, "tuple", "composition", pv),
            pool.submit(py, "separate", "composition", pv, "--separate"),
            pool.submit(py, "interop", "exercise"),
            pool.submit(py, "peers", "peer"),
            pool.submit(py, "controls", "controls"),
        ]
        py("disclosure", "disclosure", pv)
        py("boundaries", "boundaries")
        task("regression", sys.executable, "-B", "regressions.py")
        for j in jobs:
            j.result()
    audit(out)
    print("PASS fresh QGF1 replay", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    ap.add_argument("--proverif", default="proverif")
    opts = ap.parse_args()
    if opts.out:
        directory = opts.out.resolve()
        check(
            not directory.is_relative_to(HERE.parent),
            "Choose a fresh output directory outside this repository",
        )
        reproduce(directory, opts.proverif)
    audit(HERE / "results")
