"""Audit experiment invariants, then optionally replay locally. MIT. Francisco Angulo de Lafuente."""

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
COST = {"QGL2": (239288, 222748), "fixed128": (104888, 97820)}
PAIRS = ("12", "13", "23")
STAGES = {
    "handshake": "B.flight",
    "manifest": "B.begin",
    "intent": "B.collect",
    "length": "A.offer",
    "tamper": "B.collect",
    "approval": "B.approve",
    "duplicate": "B.release",
    "one": "B.release",
    "twice": "B.release",
    "wrong_key": "B.approve",
    "profile": "B.flight",
    "consent": "B.consent",
}


def check(condition, name):
    if not condition:
        raise ValueError(name)


def load(path):
    return json.loads(path.read_bytes())


def transcript(path, remote):
    info = load(path)
    check(info["remote_recipient"] is remote and set(info["profiles"]) == set(COST), "topology")
    for profile, (generated, dispatched) in COST.items():
        data = info["profiles"][profile]
        cases = data["positive"]
        check(data["negative"] == STAGES, "denial stages")
        check(
            [(x["pair"], x["payload"]) for x in cases]
            == list(itertools.product(PAIRS, (1, 1063, 4092))),
            "matrix",
        )
        for x in cases:
            vector = bytes((i * 17 + 5) % 256 for i in range(x["payload"]))
            check(x["hash"] == hashlib.sha256(vector).hexdigest(), "payload")
            check((x["generated"], x["dispatched"]) == (generated, dispatched), "budget")
            check(x.pop("ms") > 0, "time")
        traces = data["trace_size_and_dispatch"]
        check(set(traces) == set(PAIRS), "missing pair")
        for pair, trace in traces.items():
            sizes = [size for size, _ in trace]
            flags = [sent for _, sent in trace]
            check(sizes[:28] == [4658, 4514, 101, 101] * 7, "handshakes")
            expected = (
                [8192] * 21
                if profile == "QGL2"
                else [128, 4224, 256, 256, 256] + [128, 256] * 3 + [256] + [3456] * 9
            )
            check(sizes[28:] == [size + 78 for size in expected], "record schedule")
            check(flags == [True] * 41 + [i in pair for i in "123"] * 2 + [True, True], "routing")
            check(
                sum(sizes) == generated and sum(n for n, sent in trace if sent) == dispatched, "sum"
            )
    return info["profiles"]


def latency(path, detailed=True):
    data = load(path)
    trials = data["trials"]
    check(len(trials) == 40, "sample size")
    for i, t in enumerate(trials + [data["delayed"]]):
        check(t["epoch"] == 2 * i + 1 and t["late_acceptance_tested"] is (i == 40), "epoch")
        check(t["reopening_checks"] == t["pending_calls_refused"] == 5, "roles")
        for r in "AB123":
            check(
                0
                <= t["signature_ms"]
                <= t["received_ms"][r]
                <= t["blocked_ms"][r]
                <= t["all_confirmed_ms"],
                "event order",
            )
    check(data["delayed"]["received_ms"]["3"] >= 100, "delayed control")
    if detailed:
        for record in trials + [data["delayed"]]:
            for role in "AB123":
                check(
                    record["received_ms"][role]
                    <= record["committed_ms"][role]
                    <= record["blocked_ms"][role],
                    "durability order",
                )
        t = data["delayed"]
        check(
            100 <= t["probe_start_ms"] <= t["probe_answered_ms"] < t["received_ms"]["3"],
            "delayed acceptance",
        )
    samples = sorted(t["all_confirmed_ms"] for t in trials)
    stats = dict(
        n=40, median_ms=statistics.median(samples), p95_ms=samples[37], maximum_ms=samples[-1]
    )
    check(stats == data["summary"], "order statistics")
    controls = data["controls"]
    check(
        set(controls)
        == {
            "active_copy_signature_accepted",
            "old_copy_after_rekey_accepted",
            "forged_notice_denied",
            "modified_cutoff_denied",
            "modified_pins_denied",
            "stale_notice_denied",
            "skipped_epoch_barred",
            "equal_epoch_barred",
            "clock_rollback_denied",
            "steady_expiry_denied",
            "different_authority_denied",
            "undelivered_notice_denied_after_real_expiry",
        }
        and controls["active_copy_signature_accepted"] is True
        and controls["old_copy_after_rekey_accepted"] is False
        and all(v is True for k, v in controls.items() if k != "old_copy_after_rekey_accepted"),
        "controls",
    )
    return controls


def formal(path):
    obj = load(path)
    check(
        obj["model_sha256"] == hashlib.sha256((HERE / "composed.pv").read_bytes()).hexdigest(),
        "model",
    )
    good = obj["baseline"]
    check(
        len(good) == 6
        and all(t.endswith("is true.") for t in good[:-1])
        and good[-1].endswith("is false."),
        "properties",
    )
    check(
        set(obj["mutations"])
        == {
            "omit_final_mac",
            "accept_public_a3_completion",
            "omit_receiver_checks",
            "expose_content_key",
            "expose_wrapping_key",
        },
        "control coverage",
    )
    check(all(v[0].endswith("is false.") for v in obj["mutations"].values()), "counterexamples")
    return obj


def main():
    wire = transcript(DATA / "local.json", False)
    check(wire == transcript(DATA / "remote.json", True), "cross-host disagreement")
    policy = latency(DATA / "revocation.json", detailed=False)
    check(policy == latency(DATA / "repeat.json"), "second measurement")
    mutation = load(DATA / "digest.json")
    check(mutation == {k: "changed first recovered byte detected" for k in COST}, "output mutation")
    boundary = load(DATA / "boundary.json")
    check(
        boundary
        == dict(
            terminal_floor=4294967295,
            wraparound_accepted=False,
            same_key_in_newer_signed_roster_accepted=True,
            distinct_domain_rejected_old_issuer=True,
            original_floor_preserved=True,
        ),
        "epoch boundaries",
    )
    proof = formal(DATA / "symbolic.json")
    print("PASS archived matrices, traffic, policy statistics and symbolic record", flush=True)
    if len(sys.argv) == 1:
        return
    if len(sys.argv) != 3:
        raise SystemExit("Supply both a NEW output folder and ProVerif 2.05 executable.")
    dest = Path(sys.argv[1]).resolve()
    check(not dest.is_relative_to(HERE.parent), "Choose an external output folder")
    dest.mkdir(parents=True, exist_ok=False)
    exe = dest / ("receiver.exe" if os.name == "nt" else "receiver")

    def run(*cmd):
        subprocess.run(cmd, check=True, timeout=600, cwd=HERE / "recipient")

    pv = str(Path(sys.argv[2]).resolve())
    usage = subprocess.run([pv, "-help"], capture_output=True, timeout=15)
    check(b"Proverif 2.05" in usage.stdout + usage.stderr, "expected ProVerif 2.05")
    run("go", "mod", "download")
    run("go", "mod", "verify")
    run("go", "vet", "-mod=readonly", "./...")
    run("go", "build", "-mod=readonly", "-trimpath", "-o", str(exe), ".")
    run(sys.executable, "-B", HERE / "interop.py", exe, dest / "local.json")
    check(wire == transcript(dest / "local.json", False), "Go replay")
    run(sys.executable, "-B", HERE / "digest_control.py", dest / "digest.json")
    check(mutation == load(dest / "digest.json"), "digest mutation")
    run(sys.executable, "-B", HERE / "boundary.py", dest / "boundary.json")
    check(boundary == load(dest / "boundary.json"), "fresh epoch boundary")
    run(sys.executable, "-B", HERE / "revocation.py", dest / "revocation.json")
    check(policy == latency(dest / "revocation.json"), "policy replay")
    run(sys.executable, "-B", HERE / "symbolic.py", pv, dest / "symbolic.json")
    check(proof == formal(dest / "symbolic.json"), "model replay")
    print("PASS fresh local replay. Remote and hardware observations were not re-run.")


if __name__ == "__main__":
    main()
