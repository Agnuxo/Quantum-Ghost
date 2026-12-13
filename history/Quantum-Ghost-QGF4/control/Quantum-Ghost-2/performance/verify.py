"""Audit QGF2 evidence or rerun in a separate directory. MIT. Francisco Angulo de Lafuente."""

import argparse, sys, os, subprocess, hashlib, json, statistics, itertools
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from benchmark import ARMS, ORDER, summary

HERE = Path(__file__).resolve().parent


def need(ok, label):
    if not ok:
        raise ValueError(label)


def digest(name):
    return hashlib.sha256((HERE / name).read_bytes()).hexdigest()


def payload(n):
    return hashlib.sha256(bytes((i * 17 + 5) % 256 for i in range(n))).hexdigest()


def check_rows(r, old):
    frames = r["frames"]
    need(len(frames) == 49 and sum(f for n, f in frames) == 47, "frame count")
    att = r["attachments"]
    if not old:
        need(
            [v[1:] for v in att]
            == [
                [39165, 4],
                [39117, 3],
                [39021, 1],
                *[[39069, 2] for _ in range(3)],
                [39001, 3],
                [39001, 2],
            ],
            "attachments",
        )
    base = sum(n for n, flag in frames if flag)
    need(
        r["generated"] == sum(n for n, _ in frames) + sum(n for _, n, _ in att),
        "generated",
    )
    need(r["routed"] == base + sum(n for _, n, _ in att), "shared")
    need(r["unicast"] == base + sum(n * c for _, n, c in att), "unicast")
    need(
        [r[x] for x in ("generated", "routed", "unicast")]
        == ([1034142, 955780, 955780] if old else [529453, 528877, 958816]),
        "sizes",
    )
    need(r["digest"] == payload(r["n"]) and r["consent_count"] == 4, "delivery")
    need(
        r["including_enrollment_ms"] >= r["elapsed_ms"] > 0
        and (r["enrollment"], r["permit"]) == (59060, 39087),
        "timing scope",
    )


def audit(folder):
    def load(name):
        return json.loads((folder / (name + ".json")).read_bytes())

    b = load("paired")
    blocks = b["blocks"]
    need(
        b["plan_sha256"] == digest("PLAN.md")
        and len(blocks) == 12
        and len(b["warmup"]) == 4,
        "design",
    )
    seen = set()
    for i, block in enumerate(blocks):
        need(list(block) == [ARMS[j] for j in ORDER[i % 4]], "ordering")
        for arm, r in block.items():
            need(
                r["arm"] == arm
                and r["pair"] == ("12", "13", "23")[i % 3]
                and r["n"] == (1, 1063, 4092)[(i + i // 3) % 3],
                "matching",
            )
            need(r["scope"] not in seen and len(r["scope"]) == 64, "reused scope")
            seen.add(r["scope"])
            check_rows(r, arm == "QGF1")
    calc = summary(blocks)
    for k in ARMS:
        for name, val in calc[k].items():
            old = b["summary"][k][name]
            need(
                (
                    all(abs(x - y) < 1e-8 for x, y in zip(val, old))
                    if isinstance(val, list)
                    else abs(val - old) < 1e-8
                ),
                "summary",
            )
    old = load("compatible")
    need(
        len(old["rows"]) == 12
        and old["identical_replays_denied"] == 13
        and statistics.median(v["elapsed_ms"] for v in old["rows"]) == old["median"],
        "wire compatibility",
    )
    for v in old["rows"]:
        need(
            (v["generated"], v["routed"], v["digest"])
            == (1034142, 955780, payload(v["n"])),
            "legacy",
        )
    t = load("transport")
    need(len(t) == 3 and {r["pair"] for r in t} == {"12", "13", "23"}, "pairs")
    for r in t:
        need(
            (r["direct"], r["one_copy"], r["reader_bytes"], r["files"], r["readers"])
            == (216365, 312512, 742451, 8, 5),
            "storage",
        )
        reads = r["fetches"]
        need(
            len(reads) == 19
            and sum(m for _, _, m in reads) == 742451
            and r["digest"] == payload(r["size"]),
            "reads",
        )
        for name, n, c in blocks[0]["parallel"]["attachments"]:
            need(
                len({p for tag, p, m in reads if tag == name and m == n}) == c,
                "fan-out",
            )
    tests = load("interop")
    positive = tests["positive"]
    need(
        len(positive) == 21
        and {(v["js_roles"], v["witnesses"]) for v in positive}
        == set(
            itertools.product(
                ("", "A", "B", "123", "A13", "B2", "AB123"), ("12", "13", "23")
            )
        ),
        "wire coverage",
    )
    need(
        all(
            v["bytes"] == 529453 and v["sha256"] == payload(v["payload"])
            for v in positive
        ),
        "mixed content",
    )
    neg = tests["negative"]
    need(
        len(neg) == 220 and all(t["expected"] == t["observed"] for t in neg),
        "rejection point",
    )
    sets = [{v["case"] for v in neg if v["js"] == flag} for flag in (True, False)]
    need(
        sets[0] == sets[1] and len(sets[0]) == 110 and {"swap"} <= sets[0],
        "negative coverage",
    )
    need(
        {
            "sibling1",
            "absent1",
            "absent2",
            "second1",
            "second2",
            "staleA",
            "alterWA",
            "noB",
            "alterB",
            "noA",
            "primary1",
            "primary2",
        }
        <= sets[0],
        "reference checks",
    )
    p = load("peer")
    need(
        len(p) == 30
        and {(r["source"], r["change"], r["js"]) for r in p}
        == set(
            itertools.product("AB123", ("omit", "primary", "counter"), (True, False))
        ),
        "inner signature tests",
    )
    need(len(set(load("boundaries"))) == 32, "boundaries")
    c = load("controls")
    need(len(c["denied"]) == 53 and all(c["denied"].values()), "enrollment")
    need(len(c["loss"]) == len({v["loss"] for v in c["loss"]}) == 16, "subset count")
    for case in c["loss"]:
        s = set(case["loss"])
        need(
            case["record"] == case["object"] == (set("LHX") <= s)
            and case["dual_signature"] == (set("LS") <= s),
            "disclosure",
        )
    need(
        len(c["coalitions"]) == 32
        and sum(v["determines_G"] for v in c["coalitions"].values()) == 4,
        "coalitions",
    )
    need([r["n"] for r in c["stream"]] == [4092, 4092, 1017], "stream")
    txt = (folder / "regression.txt").read_text()
    need(txt.count("Blocked ") == 17 and txt.count("Passed ") == 2, "regressions")
    pv = load("proof")
    need(pv["model_sha256"] == digest("references.pv"), "model")
    need(
        len(pv["baseline"]) == 4
        and all(
            s.endswith("is true." if i != 3 else "is false.")
            for i, s in enumerate(pv["baseline"])
        ),
        "symbolic",
    )
    need(
        len(pv["controls"]) == 4
        and all(s.endswith("is false.") for s in pv["controls"].values()),
        "falsification",
    )
    print("Paired median ms", *[round(calc[k]["median_ms"], 3) for k in ARMS])
    print("PASS QGF2 evidence", flush=True)


def reproduce(out, pv):
    need(
        "QGF_LIBCRYPTO" in os.environ,
        "Set QGF_LIBCRYPTO to a trusted absolute libcrypto path",
    )
    need(
        not out.is_relative_to(HERE.parent),
        "Choose a fresh directory outside the repository",
    )
    out.mkdir(parents=True)

    def run(name, *args):
        p = subprocess.run(
            args,
            cwd=HERE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=1800,
        )
        (out / (name + ".txt")).write_bytes(p.stdout.replace(b"\r\n", b"\n"))
        p.check_returncode()
        print("PASS", name, flush=True)

    def py(name, script, *extras):
        run(name, sys.executable, "-B", script + ".py", *extras, out / (name + ".json"))

    run("python-vector", sys.executable, "-B", "vectors.py")
    run("node-vector", "node", "vectors.mjs")
    py("paired", "benchmark")
    py("compatible", "compatible")
    with ThreadPoolExecutor(4) as pool:
        jobs = [
            pool.submit(py, k, v)
            for k, v in [
                ("interop", "exercise"),
                ("controls", "controls"),
                ("peer", "peer"),
                ("boundaries", "boundaries"),
            ]
        ]
        py("proof", "symbolic", pv)
        py("transport", "transport")
        run("regression", sys.executable, "-B", "regressions.py")
        for job in jobs:
            job.result()
    audit(out)
    print("PASS fresh QGF2 replay")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path)
    ap.add_argument("--proverif", default="proverif")
    opts = ap.parse_args()
    audit(HERE / "results")
    audit(HERE / "replication")

    if opts.out:
        reproduce(opts.out.resolve(), opts.proverif)
