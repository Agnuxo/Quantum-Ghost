"""Read-only, standard-library audit of final-profile evidence. MIT."""

import sys, json, hashlib, statistics, math, itertools
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def check(ok, why):
    if not ok:
        raise ValueError(why)


def digest(f):
    return hashlib.sha256(f.read_bytes()).hexdigest()


def get(folder, key):
    return json.loads((folder / (key + ".json")).read_bytes())


def source(n):
    return (bytes(4) + (bytes(range(256)) * ((n + 255) // 256))[4:])[:n]


def hash384(n):
    return hashlib.sha384(source(n)).hexdigest()


def inventory():
    expected = {}
    for line in (ROOT / "SHA256SUMS.txt").read_text("utf-8").splitlines():
        sha, name = line.split("  ", 1)
        p = (ROOT / name).resolve()
        check(p.is_relative_to(ROOT) and p not in expected and digest(p) == sha, name)
        expected[p] = sha
    files = set()
    for folder, dirs, names in ROOT.walk():
        if folder == ROOT:
            dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        if "__pycache__" in dirs:
            dirs.remove("__pycache__")
        for n in names:
            f = folder / n
            if f != ROOT / "SHA256SUMS.txt":
                files.add(f)
    check(files == expected.keys(), "manifest coverage")
    print("PASS", len(files), "unsigned inventory entries")


def audit(folder):
    d = get(folder, "interop")
    check(
        len(d["positive"]) == 21 and all(p["bytes"] == 456371 for p in d["positive"]),
        "wire positives",
    )
    bad = d["negative"]
    check(
        len({(r["js"], r["case"]) for r in bad}) == len(bad) == 210
        and all(r["expected"] == r["observed"] for r in bad),
        "refusals",
    )
    for js in (True, False):
        check(
            all(
                any(r["js"] == js and r["case"] == "deny-" + k for r in bad)
                for k in "AB12"
            ),
            "missing vote",
        )
    c = get(folder, "controls")
    check(len(c["denied"]) == 49 and all(c["denied"].values()), "enrollment")
    check(
        len(c["coalitions"]) == 16
        and [k for k, v in c["coalitions"].items() if v["determines_G"]] == ["AB12"],
        "coalitions",
    )
    check(
        len(c["loss"]) == 16 and len({r["loss"] for r in c["loss"]}) == 16,
        "disclosures",
    )
    for row in c["loss"]:
        lost = set(row["loss"])
        check(
            row["object"] == row["record"] == (set("LHX") <= lost)
            and row["dual_signature"] == (set("LS") <= lost),
            "loss matrix",
        )
    mixed = get(folder, "objects")
    check(
        mixed["public_vector"]
        and mixed["alteration_denied"]
        and len(mixed["live"]) == 4
        and {(r["js_roles"], r["size"]) for r in mixed["live"]}
        == set(itertools.product(("A1", "B2"), (32, 1048576)))
        and all(r["sha384"] == hash384(r["size"]) for r in mixed["live"]),
        "mixed objects",
    )
    a = get(folder, "adverse")
    stalled = a["clock_and_silence"].copy()
    check(
        stalled.pop("elapsed_seconds") > 0
        and stalled
        == dict(
            invalid_initial_samples=5,
            startup_clock_controls=4,
            silent_request_denied=True,
            lock_released=True,
            pending_cleared=True,
        ),
        "clock and wait controls",
    )
    check(
        a["snapshots"] == {"none": 1, "left": 1, "right": 1, "both": 2},
        "restore counterexample",
    )
    check(len(a["payload"]) == 14 and len(a["faults"]) == 13, "fault coverage")
    check(
        a["observe_keys"]
        == dict(
            order="AB12",
            independent_ticket_draws=2,
            changed_fields_denied_per_slot=8,
            other_ticket_key_denied=2,
            old_token_denied=True,
        ),
        "C and observation",
    )
    check(
        a["faults"]["frozen_wall"] == dict(assertions=1, last="verified"),
        "permit monotonic limit",
    )
    fork = a["fork"].copy()
    check(
        fork.pop("orders")
        == [dict(first=i, accepted=[i], denied=[1 - i]) for i in (0, 1)]
        and fork.pop("timeout_recovered"),
        "client order and retry",
    )
    check(
        fork.pop("client_state_bytes") > 32
        and fork
        == dict(
            separate_authenticator=False,
            without_uv=False,
            first_with_enrolled_device=True,
            same_verifier_replay=False,
            restored_verifier_replay=True,
            copy_with_device_first=True,
            changed_message=False,
            changed_signature=False,
            after_release_copy=True,
            ordinary_delivery=True,
        ),
        "session copy",
    )
    check(
        set(a["crashes"]) == {"sealed", "decryption", "verified", "committed"}
        and all(
            r["exit"] == 37
            and r["scanned"] >= 7
            and not r["plaintext_marker"]
            and r["fixture_removed"]
            for r in a["crashes"].values()
        ),
        "crash tests",
    )
    check(
        a["faults"]["reapprove"]["assertions"] == 2
        and a["faults"]["deny"]["assertions"] == 0
        and a["faults"]["timeout"]["last"] == "committed",
        "failover and expiry",
    )
    pv = get(folder, "proof")
    qs = pv["baseline"]
    check(
        pv["model_sha256"] == digest(ROOT / "protocol/release.pv")
        and len(qs) == 10
        and len(set(qs)) == 10
        and all(q.endswith(" is true.") for q in qs[:-1])
        and qs[-1] == "RESULT not event(done) is false.",
        "model",
    )
    check(
        len(pv["controls"]) == 9
        and set(pv["controls"].values())
        == {s.replace(" is true.", " is false.") for s in qs[:-1]},
        "mutants",
    )
    b = get(folder, "benchmark")
    sizes = (32, 1048576)
    check(
        len(b["trials"]) == 12 and [x["size"] for x in b["warmup"]] == list(sizes),
        "study size",
    )
    for i, r in enumerate(b["trials"]):
        j = i // 2
        n = sizes[(j + i) % 2]
        check((r["size"], r["pair"]) == (n, ("12", "13", "23")[j % 3]), "schedule")
        check(
            r["sha384"] == hash384(n)
            and r["attempts"] == r["openings"] == r["consents"] == 1
            and r["signers"] == 4
            and not r["replacements"],
            "approval",
        )
        check(
            (r["unicast"], r["control"], r["single_copy"]) == (768815, 94181, 456371)
            and r["chunks"] == math.ceil(n / 4092)
            and r["payload_bytes"] == 40 + 4112 * r["chunks"]
            and 0 < r["webauthn_json"]
            and r["total"] == 862996 + r["payload_bytes"] + r["webauthn_json"]
            and r["elapsed_ns"] > 0,
            "measure",
        )
    for n in sizes:
        trial = [r for r in b["trials"] if r["size"] == n]
        lat = [r["elapsed_ns"] / 1e9 for r in trial]
        costs = [r["total"] for r in trial]
        print(
            "PASS",
            folder.name,
            n,
            "bytes of input. Median s",
            round(statistics.median(lat), 4),
            "median application bytes",
            statistics.median(costs),
        )


if __name__ == "__main__":
    inventory()
    for run in ("first", "clean"):
        audit(ROOT / "evidence" / run)
    if len(sys.argv) > 1:
        audit(Path(sys.argv[1]))
