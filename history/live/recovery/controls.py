"""Controlled failure and recovery trials on locally generated credentials. MIT. Francisco Angulo de Lafuente."""

from pathlib import Path
from contextlib import ExitStack
from dataclasses import replace
import json, tempfile, time, sys, sqlite3
from dual import H, ROLES, Enrollment, Journal, permit, cutoff, need, Rejected
from quorum import Identity, verify, Party, rand
from lab import Lab, Operation, flip, refused
from pipe_client import Denied, command
from cryptography.exceptions import InvalidSignature


def peer_case(op, role, mode):
    # The fixture supplies a faulty record before sealing. AEAD remains valid.
    # This distinguishes peer checks of the inner signatures from an AEAD failure.
    target = "B" if role != "B" else "1"
    outgoing = op.roles[role]
    original = outgoing._send

    def send(peer, step, body, final=False):
        if peer != target or step not in (4, 5, 6):
            return original(peer, step, body, final)
        extra = outgoing.extra
        if mode == "omit":
            return Party._send(outgoing, peer, step, body, final)
        if mode == "counter":
            return Party._send(outgoing, peer, step, body + flip(extra), final)
        raise AssertionError(mode)

    outgoing._send = send
    if role == "A":
        a = op.sender()
        refused(Rejected, op.receiver, a)
        need(op.approved == ["A"])
    elif role == "B":
        a = op.sender()
        b = op.receiver(a)
        refused(Rejected, op.grants, a, b)
        need(op.approved == ["A", "B"])
    else:
        a = op.sender()
        b = op.receiver(a)
        grants = op.grants(a, b)
        refused(Rejected, op.roles["B"].release, grants)
        need(op.approved == list("AB" + op.pair))
    need(op.roles[target].state == "dead")
    return target + "." + ("receiver" if role == "A" else "witness" if role == "B" else "release")


def doctor(lab, path):
    record = lambda epoch: Enrollment(
        lab.issuer.public,
        lab.operator.public,
        epoch,
        int(time.time()) + 60,
        tuple(Identity.generate().public for _ in range(15)),
    )
    previous = record(1)
    current = record(2)
    future = record(3)

    def start(create=False, **kw):
        return Journal(path, lab.issuer.public, lab.operator.public, create=create, **kw)

    db = start(True)
    db.install(previous, lab.sign(previous))
    db.retire(1, lab.issuer._sign(cutoff(previous.issuer, 1)))
    need(not db.live(previous.domain))
    db.retire(1, lab.issuer._sign(cutoff(previous.issuer, 1)))
    db.close()
    db = start()
    refused(Rejected, db.install, previous, lab.sign(previous))
    checks = 0
    for i in range(15):
        for j in (i, (i + 1) % 15):
            keys = list(current.keys)
            keys[j] = previous.keys[i]
            bad = replace(current, keys=tuple(keys))
            refused(Rejected, db.install, bad, lab.sign(bad))
            need(db.floor == 1 and not db.live(bad.domain))
            checks += 1
    db.install(current, lab.sign(current))
    refused(InvalidSignature, db.retire, 2, lab.operator._sign(cutoff(previous.issuer, 2)))
    refused(InvalidSignature, db.install, future, lab.sign(current))
    refused(Rejected, db.retire, 1, lab.issuer._sign(cutoff(previous.issuer, 1)))
    need(db.live(current.domain))
    db.db.execute("PRAGMA query_only=ON")
    refused(sqlite3.OperationalError, db.retire, 2, lab.issuer._sign(cutoff(current.issuer, 2)))
    need(db.failed and not db.live(current.domain))
    db.close()
    now = [time.time()]
    db = start(wall=lambda: now[0])
    need(not db.live(current.domain))
    db.install(future, lab.sign(future))
    now[0] -= 5
    refused(Rejected, db.live, future.domain)
    need(not db.live(future.domain))
    db.close()
    db = start()
    end = 2**32 - 1
    db.retire(end, lab.issuer._sign(cutoff(previous.issuer, end)))
    db.close()
    db = start()
    need(db.floor == end)
    refused(Rejected, db.install, future, lab.sign(future))
    refused(Rejected, cutoff, current.issuer, 2**32)
    db.close()
    return dict(
        reused_key_denials=checks,
        equal_cutoff_repeated=True,
        old_epoch_denied=True,
        bad_issuer_denied=True,
        altered_enrollment_denied=True,
        stale_cutoff_denied=True,
        failed_storage_closed=True,
        rollback_closed=True,
        terminal_floor_preserved=True,
    )


def run(argv, tmp):
    report = {}
    with ExitStack() as top:
        lab = Lab(tmp, argv, top)
        report["journal"] = doctor(lab, tmp / "history.db")
        # Show explicitly what an active clone CAN still do under full authorization.
        with ExitStack() as stack:
            op = Operation(lab, stack)
            op.prepare()
            clone = Identity.from_seed(op.seeds["A"])
            statement = b"QGL2/voteA" + op.z
            verify(op.e.pins["A"][1], clone._sign(statement), statement)
            op.primary["A"] = clone
            op.deliver()
            report["active_copy_with_valid_policy_and_keeper_released"] = True
            old_approval = op.requests["A"]
            old_pins = op.e.keys
            old_transport = op.transport["A"]
            old_manifest = op.manifest
            old_sig = op.sig
            old_e = op.e
        notice = lab.issuer._sign(cutoff(old_e.issuer, old_e.epoch))
        for db in lab.db.values():
            db.retire(old_e.epoch, notice)
        lab.reopen()
        for db in lab.db.values():
            refused(Rejected, db.install, old_e, old_sig)
        with ExitStack() as stack:
            op = Operation(lab, stack)
            need(set(op.e.keys).isdisjoint(old_pins))
            op.prepare()
            need(
                all(op.manifest[i : i + 32] != old_manifest[i : i + 32] for i in range(0, 224, 32))
            )
            refused(Denied, op.services["A"].approve, op.request("A", clone))
            refused(
                Denied,
                op.services["B"].approve,
                dict(op.request("B"), Signature=old_approval["Signature"]),
            )
            refused(
                Rejected,
                Party,
                "A",
                old_transport,
                op.e.pins,
                op.e.epoch,
                rand(32),
                lambda root: True,
            )
            report["replacement"] = dict(
                new_credentials=15,
                new_links=7,
                prior_approval_denied=True,
                prior_transport_denied=True,
                prior_permit_denied=True,
            )
        with ExitStack() as stack:
            op = Operation(lab, stack)
            op.prepare()
            op.deliver()
            report["replacement"]["new_delivery"] = True
        cases = {}
        for i, scenario in enumerate(
            [
                "copy_without_permit",
                "expired",
                "nonce",
                "manifest",
                "challenge",
                "digest",
                "hashes",
                "pair",
                "unselected",
                "wrong_primary",
                "deadline_edit",
            ]
        ):
            with ExitStack() as stack:
                op = Operation(lab, stack)
                op.prepare()
                r = "3" if scenario == "unselected" else "A"
                req = op.request(r)
                if scenario == "copy_without_permit":
                    req = op.request(r, Identity.from_seed(op.seeds[r]))
                    verify(op.e.pins[r][1], req["Primary"], b"QGL2/voteA" + op.z)
                    req["Signature"] = bytes(3309)
                elif scenario == "expired":
                    req["Limit"] = int(time.time()) - 1
                    req["Signature"] = lab.operator._sign(
                        permit(op.e.domain, op.e.session(op.nonce), op.z, req["Limit"])
                    )
                elif scenario == "wrong_primary":
                    req = op.request(r, op.primary["B"])
                elif scenario == "deadline_edit":
                    req["Limit"] -= 1
                elif scenario == "pair":
                    req["Pair"] = b"13"
                elif scenario != "unselected":
                    req[scenario.title()] = flip(req[scenario.title()])
                refused(Denied, op.services[r].approve, req)
                cases[scenario] = r + ".approve"
        report["intent_denials"] = cases
        bad = {}
        for role in ROLES:
            for mode in ("omit", "counter"):
                with ExitStack() as stack:
                    op = Operation(lab, stack)
                    op.prepare("13" if role == "3" else "12")
                    bad[role + "_" + mode] = peer_case(op, role, mode)
        report["peer_denials"] = bad
        with ExitStack() as stack:
            op = Operation(lab, stack)
            op.prepare()

            def during(m, detail):
                sig = op.vote("A")(m, detail)
                e = op.e.epoch
                lab.db["A"].retire(e, lab.issuer._sign(cutoff(op.e.issuer, e)))
                return sig

            refused(Rejected, op.roles["A"].sender, op.proof, op.acks, during)
            need(op.approved == ["A"] and op.roles["A"].state == "dead")
            report["cutoff_inside_callback_prevented_return"] = True
        with ExitStack() as stack:
            op = Operation(lab, stack)
            op.prepare()
            a = op.sender()
            b = op.receiver(a)
            grants = op.grants(a, b)
            e = op.e.epoch
            lab.db["B"].retire(e, lab.issuer._sign(cutoff(op.e.issuer, e)))
            refused(Rejected, op.roles["B"].release, grants)
            need(op.roles["B"].state == "dead")
            report["cutoff_after_both_grants_prevented_release"] = True
    return report


if __name__ == "__main__":
    target = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        result = run(command(sys.argv[1]), Path(tmp))
    with target.open("x") as f:
        json.dump(result, f, indent=2)
    print("PASS cloned credential boundary, authorization, peer checks, lifecycle and storage")
