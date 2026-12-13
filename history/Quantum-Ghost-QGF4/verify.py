"""Audit QGF4 observations with the standard library. MIT. Francisco Angulo de Lafuente."""

import hashlib, sys, subprocess, statistics, random, json, math, argparse, runpy
from pathlib import Path

R = Path(__file__).resolve().parent
P = R / "control" / "Quantum-Ghost-2"


def need(test, label):
    if not test:
        raise ValueError(label)


def sha(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()


def get(folder, name):
    return json.loads((folder / (name + ".json")).read_bytes())


def inv(folder):
    lines = (folder / "SHA256SUMS.txt").read_text(encoding="utf-8-sig").splitlines()
    checked = set()
    for line in lines:
        digest, f = line.split("  ", 1)
        p = (folder / f).resolve()
        need(
            p.is_relative_to(folder) and p not in checked and sha(p) == digest,
            "Invalid file " + f,
        )
        checked.add(p)
    expected = set()
    for current, dirs, names in folder.walk():
        if "__pycache__" in dirs:
            dirs.remove("__pycache__")
        if folder == R and current == R and "node_modules" in dirs:
            dirs.remove("node_modules")
        for d in dirs:
            entry = current / d
            need(
                not entry.is_symlink() and not entry.is_junction(),
                "Unexpected linked directory",
            )
        for name in names:
            entry = current / name
            if entry == folder / "SHA256SUMS.txt":
                continue
            need(entry.is_file() and not entry.is_symlink(), "Unexpected linked file")
            if (
                folder == R
                and current == R
                and name in ("package.json", "package-lock.json")
            ):
                need(
                    sha(entry) == sha(P / "selected" / name),
                    "Changed local npm metadata",
                )
                continue
            expected.add(entry)
    need(bool(expected) and checked == expected, "Manifest coverage or unexpected file")
    if folder == P:
        need(len(checked) == 138, "parent file count")
    print("PASS", folder.name, len(checked), "unsigned digests")


def credits():
    items = get(R / "credits", "inventory")
    need(
        {p["name"] for p in items}
        == {
            "OpenSSL",
            "pqcrypto",
            "cryptography",
            "cffi",
            "pycparser",
            "@noble/curves",
            "@noble/hashes",
            "@noble/post-quantum",
        }
        and len(items) == 8,
        "package names",
    )
    keys = json.loads((P / "selected/package-lock.json").read_bytes())["packages"]
    req = (R / "credits/requirements-win64.txt").read_text().splitlines()
    need(len(req) == 4, "wheel count")
    paths = set()
    for p in items:
        name = p["name"]
        need(
            p["author"] and p["license"] and p["notices"] and len(p["sha256"]) == 64,
            "dependency fields",
        )
        if name.startswith("@"):
            item = keys["node_modules/" + name]
            need(
                all(item[k] == p[k] for k in ("integrity", "version", "license")),
                "lock metadata",
            )
        elif name != "OpenSSL":
            need(
                name + "==" + p["version"] + " --hash=sha256:" + p["sha256"] in req,
                "wheel metadata",
            )
        for a in p["notices"]:
            path = (R / a["file"]).resolve()
            need(
                path.is_relative_to(R / "credits")
                and path not in paths
                and sha(path) == a["sha256"],
                "notice mismatch",
            )
            paths.add(path)
    need(len(paths) == 11 and R / "credits/pqcrypto/NOTICE" in paths, "notice coverage")
    print("PASS 8 external entries, 11 upstream notice files")


def checks(folder):
    boundary = get(folder, "boundary")
    need(
        boundary
        == [
            dict(
                available=s,
                databases=len(s) + 5,
                participants="AB12",
                keys=8,
                epoch_exhaustion="denied",
                wrong_owner="denied",
                cross_connection_stop="revoked",
            )
            for s in ("12", "123")
        ],
        "boundary",
    )
    d = get(folder, "checks")
    need(
        len(d["validation"]) == 23
        and set(d["validation"].values()) == {"Rejected", "OperationalError"},
        "early denials",
    )
    need(
        d["concurrency"] == dict(writers=6, winners=1, partial_claim_refused=True),
        "claim race",
    )
    snap = d["snapshots"]
    need(snap["one_store_claim_after_restore"] is True, "single store control")
    for key in ("none", "left", "right", "both"):
        need(
            snap[key]
            == dict(callbacks=int(key == "both"), second_output=key == "both"),
            "rollback boundary",
        )
    rows = d["replace_pairs"]
    pairs = ("12", "13", "23")
    need(
        len(rows) == 6
        and {(r["initial"], r["lost"]) for r in rows}
        == {(p, w) for p in pairs for w in p},
        "replacement coverage",
    )
    for r in rows:
        need(
            r["replacement"] in pairs
            and r["lost"] not in r["replacement"]
            and r["consents"] == 2
            and r["roles"] == 7
            and r["fresh"]
            and r["opened"] == 1
            and r["control"] == 188362
            and r["direct"] == 1498354,
            "replacement",
        )
    rows = d["faults"]
    none = {"before_claim", "closed_store", "bad_schedule"}
    opened = {
        "after_open",
        "page_denied",
        "source_changed",
        "collision",
        "left_opened",
        "right_publishing",
        "between_pages",
    }
    off = {
        "before_claim",
        "left_prepared",
        "right_first",
        "right_granted",
        "left_opened",
        "right_publishing",
        "between_pages",
    }
    stages = {
        "refusal": "page",
        "renewal_refused": "first_grant",
        "no_alternative": "first_grant",
        "after_fence": "fenced",
        "after_grants": "granted",
        "after_open": "opened",
        "page_denied": "page",
        "source_changed": "page",
        "bad_schedule": "page",
        "time_limit": "page",
        "wall_back": "page",
        "collision": "publishing",
        "before_claim": None,
        "left_prepared": "prepared",
        "right_first": "first_grant",
        "right_granted": "granted",
        "left_opened": "opened",
        "right_publishing": "publishing",
        "between_pages": "page",
        "closed_store": "claimed",
    }
    need(len(rows) == 20 and set(stages) == {r["case"] for r in rows}, "fault coverage")
    for r in rows:
        name = r["case"]
        calls = (
            []
            if name in none
            else (
                [0, 0]
                if name == "renewal_refused"
                else [0, 1] if name == "page_denied" else [0]
            )
        )
        need(
            not r["published"]
            and r["replay_refused"]
            and r["callbacks"] == calls
            and r["opened"] == r["trace"].count("opened") == int(name in opened),
            "fault outcome " + name,
        )
        need(
            (r["trace"] or [None])[-1] == stages[name]
            and len(r["stop_ms"]) == int(name in off),
            "wrong checkpoint " + name,
        )
    state = get(folder, "state")
    need(state == runpy.run_path(str(R / "formal/state.py"))["run"](), "finite model")
    proof = get(folder, "proof")
    queries = {
        "no_permit": "inj-event(accepted(t)) ==> inj-event(consent(t))",
        "wrong_first": "inj-event(accepted(t)) ==> inj-event(granted(w1[],t))",
        "no_second": "inj-event(accepted(t)) ==> inj-event(granted(w2[],t))",
        "no_left": "inj-event(accepted(t)) ==> inj-event(reservedL(t))",
        "wrong_right": "inj-event(accepted(t)) ==> inj-event(reservedR(t))",
        "unchecked_file": "inj-event(opened(t)) ==> inj-event(sealed(t))",
        "exposed_key": "not attacker(file[])",
    }
    need(
        proof
        == {
            "model_sha256": sha(R / "formal/release.pv"),
            "baseline": [f"RESULT {q} is true." for q in queries.values()]
            + ["RESULT not event(done) is false."],
            "controls": {k: f"RESULT {q} is false." for k, q in queries.items()},
        },
        "symbolic proof and weakening controls",
    )
    print(
        "PASS",
        folder.name,
        "rollback, race, six replacements, 23 early refusals, 20 faults and formal evidence",
    )


def measure(data, arms):
    blocks = data["blocks"]
    need(
        len(blocks) == 12 and [x["arm"] for x in data["warm"]] == list(arms),
        "trial count",
    )
    for i, block in enumerate(blocks):
        n = (1, 1063, 4092)[(i + i // 3) % 3]
        body = (bytes(4) + (bytes(range(256)) * 16)[4:])[:n]
        need(list(block) == list(arms[:: 1 if i % 2 == 0 else -1]), "order")
        for key, row in block.items():
            need(
                row["sha384"] == hashlib.sha384(body).hexdigest()
                and row["size"] == n
                and row["pages"] == 1
                and row["pair"] == ("12", "13", "23")[i % 3]
                and row["arm"] == key,
                "payload or trial identity",
            )
            need(
                math.isfinite(row["elapsed_ms"])
                and row["elapsed_ms"] >= row["seconds"] * 1000 > 0
                and (row["single_copy"], row["unicast"], row["control"])
                == (456307, 768751, 94181),
                "timing or byte accounting",
            )
            if key != "QG22":
                need(
                    row["attempts"] == row["openings"] == row["consents"] == 1
                    and row["signers"] == 4
                    and not row["replacements"],
                    "approval accounting",
                )
    obs = {k: [r[k]["elapsed_ms"] for r in blocks] for k in arms}
    med = {k: statistics.median(v) for k, v in obs.items()}
    diffs = [b - a for a, b in zip(*obs.values())]
    rng = random.Random(4422)
    res = sorted(
        statistics.median(rng.choices(diffs, k=len(diffs))) for _ in range(10000)
    )
    stats = data.get("summary", data)
    need(
        stats["paired_median_ms"] == statistics.median(diffs)
        and stats["interval_ms"] == [res[249], res[9749]],
        "bootstrap",
    )
    if "summary" in data:
        need(
            stats["range_median_ms"]
            == {k: [min(v), med[k], max(v)] for k, v in obs.items()},
            "trial summaries",
        )
    else:
        need(med == stats["median_ms"], "storage summaries")
    print("PASS 12 matched blocks", {k: round(v, 3) for k, v in med.items()})


def revision(folder):
    expected = {
        "late_sync": {
            "output": False,
            "simulated_clock": "expiry at fsync return",
            "request_digest_checked": True,
        },
        "fresh_lab": "changed anchor denied",
        "local-left": True,
        "local-right": False,
        "local-both": True,
        "both-left": False,
        "both-right": False,
        "both-both": True,
        "partial_stop_acknowledged": False,
        "stop_at_flush_published": False,
    }
    need(get(folder, "late") == expected, "final deadline and cancellation boundary")
    print(
        "PASS",
        folder.name,
        "time, partial administrative cancellation and restart assumptions",
    )


def accounting(folder):
    observed = get(folder, "accounting")
    need(
        observed["delivery"]
        == [
            dict(
                attempts=["12", "13", "23"][: n + 1],
                attachment_resolutions=[3] * n + [5],
                planned_direct=768751 + 729603 * n,
                unresolved_approval_allowance=78002 * n,
                control=94181 * (n + 1),
            )
            for n in range(3)
        ],
        "planned and resolved attachments",
    )
    need(
        observed["cleanup"]
        == dict(
            error=True,
            final_name=True,
            private_link=True,
            same_file=True,
            both_committed=True,
            retry_denied=True,
        ),
        "post-link cleanup",
    )


def residual(folder, hardened):
    obs = get(folder, "residual")
    need(
        obs["thread"]
        == dict(
            shared_connection=[False, False, False],
            own_connections=[True, True, True],
            published=False,
            wrong_anchor=False,
        ),
        "cross-thread admin",
    )
    for step in ("publishing", "synced"):
        r = obs[step]
        need(
            r["exit_code"] == 38
            and not r["final_name"]
            and r["private_names"] == 1
            and 0 <= r["bytes"] <= 23,
            "private file crash",
        )
    need(
        obs["synced"]["complete_match"] and obs["synced"]["bytes"] == 23,
        "residual evidence",
    )
    if hardened:
        need(obs["transient_regressions_denied"] == [1, 2, 3, 4], "clock guard")
    else:
        need(
            obs["transient_regression_at_permit_only"] == "not detected",
            "clock control",
        )
    print("PASS", folder.name, "thread, crash residue and clock controls")


def series(folder, long=False, storage=False):
    checks(folder)
    data = get(folder, "timing")
    need(data["plan"] == sha(R / "PLAN.md"), "study plan")
    measure(data, ("QG22", "QGF4"))
    info = get(folder, "storage")
    need(info["plan"] == sha(R / "ADDITIONAL-PLAN.md"), "storage plan")
    need(
        info["crash"]
        == [
            dict(storage=m, stage=s, forced_exit=37, blocked=2, output=False)
            for m in ("default", "candidate")
            for s in ("claimed", "fenced")
        ],
        "process exit",
    )
    if storage or "study" in info:
        measure(info["study"], ("default", "candidate"))
    if long or (folder / "strict.json").exists():
        item = get(folder, "strict")
        need(
            item["size"] == 1048576
            and item["pages"]
            == item["attempts"]
            == item["consents"]
            == item["openings"]
            == 257
            and item["signers"] == 1028
            and item["replacements"] == 0
            and item["plan"] == data["plan"],
            "long run coverage",
        )
        need(
            item["sha384"]
            == hashlib.sha384(bytes(4) + (bytes(range(256)) * 4096)[4:]).hexdigest(),
            "strict digest",
        )
        need(
            [item[k] for k in ("unicast", "single_copy", "control")]
            == [257 * n for n in (768751, 456307, 94181)]
            and item["seconds"] > 0
            and item["python_peak"] > 0,
            "long run ledger",
        )
        print("PASS 1 MiB with 257 separate approvals")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--fresh", type=Path)
    args = p.parse_args()
    inv(R)
    inv(P)
    credits()
    pilot = R / "evidence/pilot"
    need(
        sha(pilot / "engine-source.txt")
        == "242f8e3499ff577a3dd8c10011a4a4a7e2fdb1763c20728435e760e6ab904d9e",
        "historical code",
    )
    old = get(pilot, "pilot")
    need(
        old
        == {
            "late_sync": {
                "output": True,
                "simulated_clock": "expiry at fsync return",
                "request_digest_checked": True,
            },
            "fresh_lab": "changed anchor denied",
            "local-left": True,
            "local-right": False,
            "local-both": True,
        },
        "pilot controls",
    )
    need(
        sha(R / "evidence/revision/engine-source.txt")
        == "284135517e4c9045ecc4459e63b5aa71de475db5553d3fabe31d91b8aa9f128b",
        "intermediate engine",
    )
    need(
        sha(R / "qgf4.py")
        == "09141a1fbfbe579b848a048c1357a54ceb5016ffb2e3ede1bf5f5e959a088185",
        "tested engine",
    )
    series(pilot, True, True)
    series(R / "evidence/pilot-replay")
    for folder in (R / "evidence/revision", R / "evidence/revision-replay"):
        series(folder, folder.name == "revision")
        revision(folder)
        residual(folder, False)
    final = R / "evidence/final"
    for result in (final, R / "evidence/final-replay"):
        series(result, result == final)
        revision(result)
        residual(result, True)
        accounting(result)
        need(
            get(result, "scope")
            == dict(
                monotonic="OS monotonic behavior assumed",
                verified_page_count=1,
                approvals=["12", "23"],
                retained_original=True,
            ),
            "clock assumptions and immutable page",
        )
    if args.fresh:
        series(args.fresh)
        revision(args.fresh)
        residual(args.fresh, True)
        accounting(args.fresh)
        need(get(args.fresh, "scope") == get(final, "scope"), "fresh scope checks")
    subprocess.run(
        [
            sys.executable,
            "-B",
            str(P / "verify.py"),
            "--fresh",
            str(R / "evidence/inherited"),
        ],
        check=True,
    )
    subprocess.run(
        [sys.executable, "-B", str(R / "tests/evidence_guards.py")], check=True
    )
    print("PASS QGF4 archive audit")
