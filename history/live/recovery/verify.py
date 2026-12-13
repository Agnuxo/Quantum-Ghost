"""Audit published evidence and optionally reproduce local trials. Francisco Angulo de Lafuente. MIT."""

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys

HERE = Path(__file__).resolve().parent
DATA = HERE / "results"
PAIRS = ("12", "13", "23")
ROLES = "AB123"


def check(ok, label):
    if not ok:
        raise ValueError(label)


def load(path):
    return json.loads(path.read_bytes())


def trace(path, remote, *, initial=False):
    t = load(path)
    check(t["remote"] is remote, "topology")
    if not initial:
        check(t["repeat_input"] == "same two encrypted grants", "replay identity")
    cases = t["positive"]
    check(
        [(x["pair"], x["n"]) for x in cases] == list(itertools.product(PAIRS, (1, 1063, 4092))),
        "grid",
    )
    cost = 7 * (4658 + 4514 + 101 + 101) + 4 * 128 + 4224 + 7 * 256 + 9 * 6784 + 21 * 78
    for x in cases:
        vector = bytes((17 * i + 5) % 256 for i in range(x["n"]))
        check(x["digest"] == hashlib.sha256(vector).hexdigest(), "hash")
        check(x["generated"] == cost and x["routed"] == cost - 2 * (6784 + 78), "budget")
        check(x["consent_count"] == 4 and x.pop("elapsed_ms") > 0, "authorized")
    check(
        t["repeat_release_denied"] == t["replays_denied"] == 9
        and tuple(t["post_recovery_pairs"]) == PAIRS,
        "recovery",
    )
    rows = t["retirements"]
    check(len(rows) == 30, "sample size")
    for i, row in enumerate(rows + [t["delay_control"]]):
        check(row["pair"] == PAIRS[i % 3] and row["epoch"] == 10 + i, "trial order")
        check(row["pending_sender_refused"] and row["post_cutoff_signing_refusals"] == 4, "denials")
        end = row["all_confirmed_ms"]
        check(0 <= row["signature_ms"] <= row["durable_ms"] <= end, "durability")
        for r in ROLES:
            check(
                row["signature_ms"] <= row["dispatch_ms"][r] <= row["ack_ms"][r] <= end,
                "acknowledgment order",
            )
        if i == 30:
            check(
                row["signature_ms"] + 99.999
                <= row["delayed_approval_ms"]
                <= row["dispatch_ms"]["A"],
                "held notice",
            )
        else:
            check(row["delayed_approval_ms"] is None, "ordinary")
    values = sorted(x["all_confirmed_ms"] for x in rows)
    check(
        t["summary"]
        == dict(
            n=30, median_ms=statistics.median(values), p95_ms=values[28], maximum_ms=values[-1]
        ),
        "statistics",
    )
    return cases


def archived():
    check(
        hashlib.sha256((HERE / "PLAN.md").read_bytes()).hexdigest()
        == "9d762aa8416f541a8d72343941591f94b73aceab872249fa5ba6450ddd5977c4",
        "plan hash",
    )
    c = trace(DATA / "local.json", False)
    check(c == trace(DATA / "remote.json", True), "topology mismatch")
    for name in ("local", "remote"):
        check(
            trace(DATA / ("initial-" + name + ".json"), name == "remote", initial=True) == c,
            "initial cases",
        )
    boundary = load(DATA / "boundaries.json")
    check(
        boundary["boundary"]
        == [dict(expiry=str(2**62 + k), python=k < 0, go=k < 0) for k in (-1, 0, 1)],
        "expiry limits",
    )
    check(
        boundary["identical_vote_requests_denied"] == {"A": 3, "B": 3, "1": 2, "2": 2, "3": 2},
        "all-role retries",
    )
    for name in ("local", "remote"):
        check(trace(DATA / ("final-" + name + ".json"), name == "remote") == c, "corrected binary")
    control = load(DATA / "controls.json")
    check(control["active_copy_with_valid_policy_and_keeper_released"] is True, "clone boundary")
    check(
        control["journal"]["reused_key_denials"] == 30 and all(control["journal"].values()),
        "history",
    )
    check(
        control["cutoff_inside_callback_prevented_return"]
        and control["cutoff_after_both_grants_prevented_release"],
        "late retirement",
    )
    check(len(control["intent_denials"]) == 11 and len(control["peer_denials"]) == 10, "case count")
    for r in ROLES:
        for mode in ("omit", "counter"):
            point = {"A": "B.receiver", "B": "1.witness"}.get(r, "B.release")
            check(control["peer_denials"][r + "_" + mode] == point, "peer")
    check(
        all(control["replacement"].values())
        and control["replacement"]["new_credentials"] == 15
        and control["replacement"]["new_links"] == 7,
        "replacement",
    )
    sharing = load(DATA / "sharing.json")
    check(sharing["assignments"] == 64 and len(sharing["subsets"]) == 32, "finite model")
    for n, row in enumerate(sharing["subsets"]):
        factors = "".join(r for i, r in enumerate(ROLES) if n & (1 << i))
        exp = factors in ("AB12", "AB13", "AB23", "AB123")
        check(
            row["factors"] == factors
            and row["authorized"] is exp
            and row["total_variation"] == int(exp),
            "access structure",
        )
    for label, model, queries, mutants in (
        ("proof", "approval", 6, 10),
        ("combined", "dual", 8, 5),
    ):
        record = load(DATA / (label + ".json"))
        check(
            record["model_sha256"]
            == hashlib.sha256((HERE / (model + ".pv")).read_bytes()).hexdigest(),
            "source hash",
        )
        check(
            record["veto"].startswith("RESULT not event(release(")
            and record["veto"].endswith("is true."),
            "veto",
        )
        base = record["baseline"]
        check(
            len(base) == queries
            and all(s.endswith("is true.") for s in base[:-1])
            and base[-1].endswith("is false."),
            "reachability",
        )
        check(
            len(record["controls"]) == mutants
            and all(s.endswith("is false.") for s in record["controls"].values()),
            "counterexamples",
        )
    web = load(DATA / "browser.json")
    check(
        web["virtual"]
        and not web["hardware_attested"]
        and web["checked_permits"] == 3
        and tuple(web["complete_releases"]) == PAIRS
        and len(web["refusals"]) == 6,
        "browser",
    )
    print(
        "PASS both archives, expected costs, timing order, key recovery, finite and symbolic results",
        flush=True,
    )
    return c


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path)
    parser.add_argument("--proverif", type=Path)
    parser.add_argument("--browser", action="store_true")
    args = parser.parse_args()
    expected = archived()
    if not (args.out or args.proverif or args.browser):
        return
    if not (args.out and args.proverif):
        parser.error("Provide --out and --proverif together")
    out = args.out.resolve()
    check(not out.is_relative_to(HERE.parent), "External output folder required")
    out.mkdir(parents=True, exist_ok=False)
    tool = str(args.proverif.resolve())
    version = subprocess.run([tool, "-help"], capture_output=True, timeout=15)
    check(b"Proverif 2.05" in version.stdout + version.stderr, "ProVerif version")
    keeper = out / ("custodian.exe" if os.name == "nt" else "custodian")

    def run(*cmd):
        subprocess.run(cmd, cwd=HERE / "keeper", timeout=600, check=True)

    run("go", "mod", "download")
    run("go", "mod", "verify")
    run("go", "vet", "-mod=readonly", "./...")
    run("go", "build", "-mod=readonly", "-trimpath", "-o", keeper, ".")
    tasks = [
        ("boundaries", "boundaries", [keeper]),
        ("sharing", "sharing", []),
        ("controls", "controls", [keeper]),
        ("lab", "local", [keeper]),
        ("symbolic", "proof", [tool]),
        ("combined", "combined", [tool]),
    ]
    if args.browser:
        tasks.append(("user_gate", "browser", [keeper]))
    for script, record, params in tasks:
        filename = record + ".json"
        run(sys.executable, "-B", HERE / (script + ".py"), *params, out / filename)
        if record == "local":
            check(trace(out / filename, False) == expected, "replayed matrix")
        else:
            old, new = load(DATA / filename), load(out / filename)
            if record == "browser":
                for x in (old, new):
                    x.pop("browser")
            check(new == old, record)
    print("PASS full local run. Browser replay:", args.browser, "Remote run is separate.")


if __name__ == "__main__":
    main()
