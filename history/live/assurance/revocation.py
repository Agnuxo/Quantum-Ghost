"""Five-process revocation experiment. Disposable credentials, no deployment.
Francisco Angulo de Lafuente. MIT. Run as a script from the release checkout.
"""

import json
import math
import multiprocessing as mp
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path
from cryptography.exceptions import InvalidSignature

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "quorum"))
from quorum import Identity, Party, ROLES, Rejected, need, rand, roster, verify
from directory import message
from gate import Gate, retirement

clock = time.perf_counter_ns


def refused(fn, *args):
    try:
        fn(*args)
    except (Rejected, InvalidSignature):
        return
    raise AssertionError("Unexpected authorization")


def read(pipe):
    if not pipe.poll(30):
        raise TimeoutError("Worker timeout")
    return pipe.recv()


def exercise_role(pipe, role, db, authority):
    gate = Gate(db, authority, provision=True)
    old = None
    while True:
        task = read(pipe)
        if task is None:
            gate.close()
            return
        epoch, tx = task
        key = Identity.generate()
        approval = Identity.generate()
        pipe.send([key.public, approval.public])
        pins, expiry, signature = read(pipe)
        active = (epoch, pins, expiry, signature)
        root = roster(epoch, pins)
        gate.install(*active)
        need(gate(root) and not gate(old))

        def new_party():
            return Party(role, key, pins, epoch, tx, gate)

        if role == "A":
            initiator = new_party()
            pipe.send({r: initiator.handshake(r, "start") for r in ROLES[1:]})
            initiator.abort()
            command = ("B", "start")
        else:
            command = ("A", "reply", read(pipe))
        positive = new_party()
        need(len(positive.handshake(*command)) > 0)
        positive.abort()
        pending = new_party()
        pipe.send("armed")
        notice = read(pipe)
        if notice == "probe":
            # The authority has already signed, but this role has no copy yet.
            probe = new_party()
            probe_start = clock()
            need(len(probe.handshake(*command)) > 0)
            answered = clock()
            probe.abort()
            pipe.send(("still live", probe_start, answered))
            notice = read(pipe)
        received = clock()
        gate.retire(*notice)
        committed = clock()
        refused(pending.handshake, *command)
        need(pending.state == "dead" and not gate(root))
        pipe.send((received, committed, clock()))
        gate.close()
        gate = Gate(db, authority)
        need(gate.floor == notice[0] and not gate(root))
        refused(gate.install, *active)
        refused(new_party)
        pipe.send("reopened")
        old = root


def controls(directory):
    issuer = Identity.generate()
    forged = Identity.generate()
    seed = rand(32)
    genuine, copy = Identity.from_seed(seed), Identity.from_seed(seed)
    old = {r: [Identity.generate().public, Identity.generate().public] for r in ROLES}
    old["B"][1] = genuine.public
    new = {r: [Identity.generate().public, Identity.generate().public] for r in ROLES}
    w, m = [1000], [0]
    db = directory / "policy.db"
    gate = Gate(db, issuer.public, provision=True, wall=lambda: w[0], mono=lambda: m[0])

    def enrollment(e, pins):
        return e, pins, 1010, issuer._sign(message(e, pins, 1010))

    gate.install(*enrollment(1, old))
    root = roster(1, old)
    statement = b"QGL2/voteB" + rand(32)
    verify(old["B"][1], copy._sign(statement), statement)
    refused(gate.retire, 2, forged._sign(retirement(2)))
    refused(gate.retire, 3, issuer._sign(retirement(2)))
    refused(gate.install, 2, new, 1010, issuer._sign(message(2, old, 1010)))
    need(gate(root))
    same = issuer._sign(retirement(1))
    gate.retire(1, same)
    need(not gate(root))
    gate.retire(1, same)
    need(not gate(root))
    gate.close()
    gate = Gate(db, issuer.public, wall=lambda: w[0], mono=lambda: m[0])
    need(gate.floor == 1 and not gate(root))
    refused(gate.install, *enrollment(1, old))
    gate.retire(4, issuer._sign(retirement(4)))
    refused(gate.install, *enrollment(3, old))
    gate.install(*enrollment(5, new))
    refused(gate.retire, 4, issuer._sign(retirement(4)))
    need(gate(roster(5, new)) and not gate(root))
    refused(verify, new["B"][1], copy._sign(statement), statement)
    m[0] = 10
    need(not gate(roster(5, new)))
    gate.install(*enrollment(6, new))
    w[0] -= 1
    need(not gate(roster(6, new)))
    w[0] += 1
    need(not gate(roster(6, new)))
    gate.close()
    refused(Gate, db, forged.public)
    gate = Gate(db, issuer.public)
    expiry = int(time.time()) + 2
    gate.install(7, new, expiry, issuer._sign(message(7, new, expiry)))
    current = roster(7, new)
    need(gate(current))
    time.sleep(max(0, expiry - time.time() + 0.02))
    need(not gate(current))
    gate.close()
    return dict(
        active_copy_signature_accepted=True,
        old_copy_after_rekey_accepted=False,
        forged_notice_denied=True,
        modified_cutoff_denied=True,
        modified_pins_denied=True,
        stale_notice_denied=True,
        skipped_epoch_barred=True,
        equal_epoch_barred=True,
        clock_rollback_denied=True,
        steady_expiry_denied=True,
        different_authority_denied=True,
        undelivered_notice_denied_after_real_expiry=True,
    )


def trial(peers, issuer, index, delay=False):
    epoch, tx = 2 * index + 1, rand(32)
    for pipe in peers.values():
        pipe.send((epoch, tx))
    pins = {r: read(p) for r, p in peers.items()}
    expiry = int(time.time()) + 30
    sig = issuer._sign(message(epoch, pins, expiry))
    for pipe in peers.values():
        pipe.send((pins, expiry, sig))
    handshakes = read(peers["A"])
    for r in ROLES[1:]:
        peers[r].send(handshakes[r])
    for pipe in peers.values():
        need(read(pipe) == "armed")
    start = clock()
    notice = (epoch + 1, issuer._sign(retirement(epoch + 1)))
    signed = clock()
    for r, pipe in peers.items():
        if delay and r == "3":
            time.sleep(0.100)
            pipe.send("probe")
            state, probe_start, answered = read(pipe)
            need(state == "still live")
        pipe.send(notice)
    data = {r: read(p) for r, p in peers.items()}
    end = clock()
    for pipe in peers.values():
        need(read(pipe) == "reopened")
    need(
        all(
            start <= signed <= recv <= commit <= done <= end for recv, commit, done in data.values()
        )
    )
    ms = lambda ns: round(ns / 1e6, 6)
    if delay:
        need(start + 100_000_000 <= probe_start <= answered < data["3"][0])
    return dict(
        epoch=epoch,
        signature_ms=ms(signed - start),
        all_confirmed_ms=ms(end - start),
        probe_start_ms=ms(probe_start - start) if delay else None,
        probe_answered_ms=ms(answered - start) if delay else None,
        committed_ms={r: ms(c - start) for r, (a, c, b) in data.items()},
        received_ms={r: ms(a - start) for r, (a, c, b) in data.items()},
        blocked_ms={r: ms(b - start) for r, (a, c, b) in data.items()},
        pending_calls_refused=len(data),
        reopening_checks=len(data),
        late_acceptance_tested=delay,
    )


def run(directory):
    issuer = Identity.generate()
    peers, jobs = {}, []
    ctx = mp.get_context("spawn")
    try:
        for role in ROLES:
            parent, child = ctx.Pipe()
            worker = ctx.Process(
                target=exercise_role, args=(child, role, directory / (role + ".db"), issuer.public)
            )
            worker.start()
            jobs.append(worker)
            child.close()
            peers[role] = parent
        samples = [trial(peers, issuer, i) for i in range(40)]
        delayed = trial(peers, issuer, len(samples), True)
        for pipe in peers.values():
            pipe.send(None)
        for job in jobs:
            job.join(10)
            need(job.exitcode == 0)
    finally:
        for pipe in peers.values():
            pipe.close()
        for job in jobs:
            if job.is_alive():
                job.terminate()
                job.join(3)
    values = sorted(x["all_confirmed_ms"] for x in samples)
    summary = dict(
        n=len(values),
        median_ms=statistics.median(values),
        p95_ms=values[math.ceil(0.95 * len(values)) - 1],
        maximum_ms=max(values),
    )
    return dict(
        platform=platform.system(),
        python=platform.python_version(),
        summary=summary,
        trials=samples,
        delayed=delayed,
        controls=controls(directory),
    )


if __name__ == "__main__":
    mp.freeze_support()
    dest = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(dir=dest.parent) as scratch:
        report = run(Path(scratch))
    with dest.open("x") as f:
        json.dump(report, f, indent=2)
    print(report["summary"], "delayed", report["delayed"]["all_confirmed_ms"])
