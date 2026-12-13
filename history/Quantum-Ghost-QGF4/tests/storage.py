"""Additional storage study and process interruption controls. MIT."""

import sys, time, sqlite3, os, json, statistics, random, tempfile, subprocess, hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from lab import fixture, execute, need, PAIRS, fingerprint
from qgf4 import Store, Intent, rand, authority, Rejected, Guard, Ledger, Lab
from contextlib import closing, ExitStack


def candidate(g):
    handles = (
        [s.db for s in g.stores] + [g.ledger.db] + [d.db for d in g.lab.db.values()]
    )
    for db in handles:
        need(db.execute("PRAGMA journal_mode=TRUNCATE").fetchone() == ("truncate",))
        db.execute("PRAGMA synchronous=EXTRA")
        need(db.execute("PRAGMA synchronous").fetchone() == (3,))
    return len(handles)


def one(arm, pair, n):
    with fixture(n, pair) as (g, s, src, dst):
        if arm == "candidate":
            need(candidate(g) == 7)
        start = time.perf_counter()
        row = execute(g, s, src, dst)
        ms = 1000 * (time.perf_counter() - start)
        need(
            fingerprint(dst) == s.expected
            and row["unicast"] == 768751
            and row["control"] == 94181
            and row["consents"] == 1
            and row["signers"] == 4
        )
        return dict(**row, elapsed_ms=ms, pair=pair, arm=arm)


def compare():
    arms = ("default", "candidate")
    warm = [one(k, "13", 1) for k in arms]
    rows = []
    for i in range(12):
        pair = PAIRS[i % 3]
        n = (1, 1063, 4092)[(i + i // 3) % 3]
        rows.append({k: one(k, pair, n) for k in arms[:: 1 if i % 2 == 0 else -1]})
        print("Storage", i + 1, flush=True)
    diff = [v["candidate"]["elapsed_ms"] - v["default"]["elapsed_ms"] for v in rows]
    rng = random.Random(4422)
    dist = sorted(statistics.median(rng.choices(diff, k=12)) for _ in range(10000))
    return dict(
        warm=warm,
        blocks=rows,
        paired_median_ms=statistics.median(diff),
        interval_ms=[dist[249], dist[9749]],
        median_ms={
            k: statistics.median(v[k]["elapsed_ms"] for v in rows) for k in arms
        },
    )


def child(p, mode, stage):
    # The outer temporary directory belongs to the test parent process.
    with ExitStack() as stack:
        lab = Lab(p, stack, available="12")
        from lab import open_stores

        g = open_stores(lab, p, stack, bytes(32), True)
        if mode == "candidate":
            candidate(g)
        f = p / "source"
        f.write_bytes(b"synthetic")
        s = Intent(bytes(32), bytes(32), fingerprint(f), 9, int(time.time()) + 600)
        (p / "public.json").write_text(json.dumps([g.ledger.anchor.hex(), s.expires]))

        def notice(when, index, pair):
            if when == stage:
                os._exit(37)

        execute(g, s, f, p / "result", observe=notice)
        raise AssertionError("Expected forced exit")


def crash():
    out = []
    for storage in ("default", "candidate"):
        for stage in ("claimed", "fenced"):
            with tempfile.TemporaryDirectory() as t:
                p = Path(t)
                rc = subprocess.run(
                    [sys.executable, "-B", __file__, "child", str(p), storage, stage],
                    timeout=150,
                ).returncode
                need(rc == 37 and not (p / "result").exists())
                anchor, expires = json.loads((p / "public.json").read_bytes())
                s = Intent(bytes(32), bytes(32), fingerprint(p / "source"), 9, expires)
                for side in ("left", "right"):
                    with closing(
                        Store(p / (side + ".db"), bytes.fromhex(anchor), side)
                    ) as store:
                        need(
                            store.db.execute("PRAGMA integrity_check").fetchall()
                            == [("ok",)]
                        )
                        expect = "active" if stage == "claimed" else "fenced"
                        need(
                            store.db.execute("SELECT digest,phase FROM jobs").fetchall()
                            == [(s.digest, expect)]
                        )
                        try:
                            store.claim(s, rand(32))
                        except Rejected:
                            pass
                        else:
                            raise AssertionError("Token replay")
                with closing(Ledger(p / "page.db", bytes.fromhex(anchor))) as db:
                    need(
                        db.db.execute("SELECT status FROM requests").fetchall()
                        == ([] if stage == "claimed" else [("fenced",)])
                    )
                out.append(
                    dict(
                        storage=storage,
                        stage=stage,
                        forced_exit=rc,
                        blocked=2,
                        output=False,
                    )
                )
    return out


if __name__ == "__main__":
    if sys.argv[1] == "child":
        child(Path(sys.argv[2]), *sys.argv[3:])
    else:
        results = dict(
            plan=hashlib.sha256((ROOT / "ADDITIONAL-PLAN.md").read_bytes()).hexdigest(),
            sqlite=sqlite3.sqlite_version,
            crash=crash(),
        )
        if "--measure" in sys.argv:
            results["study"] = compare()
        with open(sys.argv[1], "x") as f:
            json.dump(results, f, indent=2)
        print("PASS crash controls", results.get("study", {}).get("median_ms"))
