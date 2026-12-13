"""Stateful availability, replay and consent controls. MIT."""

import sys, json, tempfile, sqlite3
from pathlib import Path
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "selected"))
from enrolled import Lab, Operation
from gate import Request, Coordinator, Ledger, PAIRS
from parties import H, need, Rejected, rand, verify, Identity
from cryptography.exceptions import InvalidSignature, InvalidTag
from policy import cutoff, Journal


def deny(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except (InvalidSignature, InvalidTag, Rejected, ValueError):
        return
    raise AssertionError("Unexpected success")


def test(p, stack):
    lab = Lab(p, stack)
    anchor = H(b"QG22/authority", lab.issuer.public, lab.operator.public)
    deny(Journal, lab.paths["1"], lab.issuer.public, lab.operator.public, physical="2")
    path = p / "intents.db"
    ledger = Ledger(path, anchor, create=True)
    stack.callback(ledger.close)
    c = Coordinator(lab, ledger)
    results = {}

    def request():
        return Request(rand(32), rand(32), H(data), PAIRS)

    data = b"synthetic"
    for pair in PAIRS:
        for fault in ("prepared", "voted", "first_grant"):
            active = set(pair)
            req = request()
            decisions = []

            def observe(stage, seats, lease, domain):
                if stage == fault and len(decisions) == 1:
                    active.clear()
                    active.update(set("123") - {pair[0]})

            def consent(*args):
                decisions.append(args)
                return True

            out = c.deliver(req, data, consent, lambda: active, observe=observe)
            need(
                out == data
                and len(decisions) == 2
                and decisions[0][1] == pair
                and decisions[1][1] == "".join(sorted(active))
            )
            need(all(a != b for a, b in zip(decisions[0][1:], decisions[1][1:])))
            need(ledger.status(req) == "finished")
            deny(c.deliver, req, data, consent, lambda: active)
            need(len(decisions) == 2)
            results[f"{pair}-{fault}"] = [d[1] for d in decisions]
    req = request()
    deny(c.deliver, req, data, lambda *a: False, lambda: "12")
    need(ledger.status(req) == "refused")
    deny(c.deliver, req, data, lambda *a: True, lambda: "13")
    req = request()
    deny(c.deliver, req, data + b"!", lambda *a: True, lambda: "12")
    deny(c.deliver, replace(req, pairs=("23",)), data, lambda *a: True, lambda: "12")
    for bad in (("11",), ("21",), ("12", "12"), (), ("14",)):
        deny(replace, req, pairs=bad)
    deny(c.deliver, req, data, lambda *a: True, lambda: "1")
    need(ledger.status(req) is None)

    def disconnect(stage, *args):
        if stage == "both_grants":
            raise ConnectionError("simulated lost response")

    try:
        c.deliver(req, data, lambda *a: True, lambda: "12", observe=disconnect)
        raise AssertionError("lost response")
    except ConnectionError:
        pass
    need(ledger.status(req) == "fenced")
    other = Ledger(path, anchor)
    stack.callback(other.close)
    deny(other.start, req, "13")
    deny(other.start, replace(req, audience=rand(32)), "12")
    deny(Ledger, path, rand(32))
    old = request()
    lease = ledger.start(old, "13")
    deny(other.start, old, "12")
    ledger.advance(old, lease, "aborted")
    deny(other.start, old, "13")
    new = other.start(old, "23")
    deny(ledger.advance, old, lease, "fenced")
    other.advance(old, new, "refused")
    # Two distinct SQLite connections race for the same intent.
    bar = Barrier(2)
    race = request()

    def compete(seats):
        db = Ledger(path, anchor)
        try:
            bar.wait(timeout=10)
            try:
                return db.start(race, seats)
            except Rejected:
                return None
        finally:
            db.close()

    with ThreadPoolExecutor(2) as pool:
        starts = list(pool.map(compete, ("13", "23")))
    need(sum(bool(v) for v in starts) == 1)
    barrier = Barrier(2)

    def commit(_):
        db = Ledger(path, anchor)
        try:
            barrier.wait(timeout=10)
            try:
                db.advance(race, next(v for v in starts if v), "fenced")
                return True
            except Rejected:
                return False
        finally:
            db.close()

    with ThreadPoolExecutor(2) as pool:
        wins = list(pool.map(commit, range(2)))
    need(sum(wins) == 1)
    # A previous pair's approvals, grant and signed enrollment must not transfer.
    with ExitStack() as st:
        op = Operation(lab, st, seats="12", intent=rand(32))
        op.prepare(data=data, consent=lambda *a: True)
        deny(lab.db["3"].install, op.e, op.sig)
        deny(verify, op.e.issuer, op.sig, replace(op.e, seats=b"13").message)
        deny(verify, op.e.issuer, op.sig, replace(op.e, intent=rand(32)).message)
        deny(replace, op.e, keys=op.e.keys[:-1] + (op.e.keys[0],))
        deny(
            op.services["A"].sign,
            **dict(op.request("A"), Signature=bytes(len(op.permit))),
        )
        foreign = Identity.generate()
        deny(
            op.services["A"].sign,
            **dict(op.request("A"), Primary=foreign.primary.sign(b"QG22/voteA" + op.z)),
        )
        old_req = op.request("A")
        a = op.sender()
        deny(op.services["A"].sign, **old_req)
        b = op.receiver(a)
        grants = op.grants(a, b)
        revoke = cutoff(op.e.issuer, op.e.epoch)
        lab.db["B"].retire(op.e.epoch, lab.issuer._sign(revoke))
        deny(op.roles["B"].release, grants)
        lab.reopen()
        deny(lab.db["A"].install, op.e, op.sig)
    with ExitStack() as st:
        op = Operation(lab, st, seats="13", intent=rand(32))
        op.prepare(data=data, consent=lambda *a: True)
        deny(op.services["A"].sign, **old_req)
        a = op.sender()
        b = op.receiver(a)
        other_grants = op.grants(a, b)
        deny(op.roles["B"].release, {"1": grants["1"], "2": other_grants["2"]})
    return dict(
        replacements=results,
        lost_ack="fenced",
        start_winners=1,
        commit_winners=1,
        controls=[
            "mismatched journal",
            "unenrolled witness",
            "intent reuse",
            "unapproved pair",
            "single witness",
            "ambiguous failure",
            "restart",
            "changed audience",
            "wrong anchor",
            "stale lease",
            "changed mapping",
            "changed intent",
            "aliased signer",
            "primary without permit",
            "wrong primary",
            "spent approval",
            "retired grant",
            "old enrollment",
            "prior approval",
            "mixed grants",
        ],
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        result = test(Path(tmp), stack)
        with open(sys.argv[1], "x") as f:
            json.dump(result, f, indent=2)
        print("PASS signed pair replacement", len(result["replacements"]))
