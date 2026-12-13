"""Disposable, paired recovery experiment. MIT. Francisco Angulo de Lafuente.
The fixture emulates the policy authority. There is no human authorization here.
"""

import argparse
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from dataclasses import replace
import time, tempfile, json, statistics, math, sys, platform
from dual import H, ROLES, PAIRS, Enrollment, Journal, permit, cutoff, DualParty, SIG, need
from quorum import Identity, Rejected, verify, rand
from cryptography.exceptions import InvalidSignature
from pipe_client import Denied, Process, command

clock = time.perf_counter_ns


def ms(start, end):
    return round((end - start) / 1e6, 6)


def flip(b):
    return bytes([b[0] ^ 1]) + b[1:]


def refused(error, fn, *args):
    try:
        fn(*args)
    except error:
        return
    raise AssertionError("Unexpected success")


def all_roles(fn):
    with ThreadPoolExecutor(max_workers=5) as pool:
        jobs = {role: pool.submit(fn, role) for role in ROLES}
        return {r: t.result() for r, t in jobs.items()}


class Lab:
    def __init__(self, tmp, argv, stack):
        self.issuer, self.operator = Identity.generate(), Identity.generate()
        self.argv = argv
        self.paths = {r: tmp / (r + ".sqlite") for r in ROLES}
        self.db = {}
        for r in ROLES:
            self.db[r] = self.open(r, True)
        stack.callback(self.close)
        self.epoch = 0

    def open(self, r, create=False):
        return Journal(self.paths[r], self.issuer.public, self.operator.public, create=create)

    def close(self):
        for db in self.db.values():
            db.close()

    def reopen(self):
        for r in ROLES:
            self.db[r].close()
            self.db[r] = self.open(r)

    def sign(self, enrollment):
        return self.issuer._sign(enrollment.message)


class Operation:
    def __init__(self, lab, stack):
        self.lab = lab
        self.services = {}
        self.transport = {r: Identity.generate() for r in ROLES}
        self.seeds = {r: rand(32) for r in ROLES}
        self.primary = {r: Identity.from_seed(s) for r, s in self.seeds.items()}
        for r in ROLES:
            proc = Process(lab.argv)
            self.services[r] = proc
            stack.callback(proc.close)
        keys = all_roles(
            lambda r: self.services[r].start(r, lab.issuer.public, lab.operator.public)
        )
        lab.epoch += 1
        e = Enrollment(
            lab.issuer.public,
            lab.operator.public,
            lab.epoch,
            int(time.time()) + 60,
            tuple(k for r in ROLES for k in (self.transport[r].public, self.primary[r].public))
            + tuple(keys[r] for r in ROLES),
        )
        self.e = e
        self.sig = lab.sign(e)
        for db in lab.db.values():
            db.install(e, self.sig)
        all_roles(lambda r: self.services[r].install(e, self.sig))
        self.nonce = rand(32)
        self.roles = {r: DualParty(r, self.transport[r], e, self.nonce, lab.db[r]) for r in ROLES}
        for p in self.roles.values():
            stack.callback(p.abort)
        self.wire = []
        self.requests = {}
        self.approved = []

    def take(self, b, forward=True):
        self.wire.append((len(b), forward))
        return b

    def prepare(self, pair="12", n=31):
        self.start = clock()
        self.pair = pair
        self.data = bytes((17 * i + 5) % 256 for i in range(n))
        p = self.roles
        ids = []
        for i, j in PAIRS:
            one = self.take(p[i].handshake(j, "start"))
            two = self.take(p[j].handshake(i, "reply", one))
            three = self.take(p[i].handshake(j, "confirm", two))
            four = self.take(p[j].handshake(i, "finish", three))
            p[i].handshake(j, "accept", four)
            ids.append(H(b"QGP2/channel", one, two, three, four))
        self.manifest = b"".join(ids)
        for party in p.values():
            party.bind(self.manifest)
        request = self.take(p["B"].begin())

        def record(detail):
            need(detail["root"] == p["A"].root and detail["tx"] == self.e.session(self.nonce))
            self.intent = detail["digest"]
            return True

        offers = p["A"].offer(request, self.data, record)
        for o in offers.values():
            self.take(o)
        records = {i: p[i].store(offers[i]) for i in "123"}
        for row in records.values():
            for packet in row.values():
                self.take(packet)
        self.acks = {i: r["A"] for i, r in records.items()}
        self.proof = self.take(
            p["B"].collect(offers["B"], {i: r["B"] for i, r in records.items()}, pair.encode())
        )
        b = p["B"]
        need(b.digest == self.intent and b.pair == pair.encode() and b.manifest == self.manifest)
        self.z = b.final
        self.limit = min(self.e.expiry, int(time.time()) + 30)
        self.permit = self.lab.operator._sign(permit(self.e.domain, b.tx, self.z, self.limit))
        self.base = dict(
            Nonce=self.nonce,
            Manifest=self.manifest,
            Challenge=b.q,
            Digest=self.intent,
            Hashes=b.hashes,
            Pair=b.pair,
            Limit=self.limit,
            Signature=self.permit,
        )

    def request(self, r, identity=None):
        primary = (identity or self.primary[r])._sign(b"QGL2/vote" + r.encode() + self.z)
        return dict(self.base, Primary=primary)

    def vote(self, r):
        def fn(message, detail):
            need(
                message == b"QGL2/vote" + r.encode() + self.z
                and detail["digest"] == self.intent
                and detail["manifest"] == self.manifest
            )
            req = self.request(r)
            self.requests[r] = req
            signature = self.services[r].approve(req)
            self.approved.append(r)
            return req["Primary"], signature

        return fn

    def sender(self):
        values = self.roles["A"].sender(self.proof, self.acks, self.vote("A"))
        for r, v in values.items():
            self.take(v, r in "B" + self.pair)
        return values

    def receiver(self, values):
        packets = self.roles["B"].receiver(values["B"], self.vote("B"))
        for r, v in packets.items():
            self.take(v, r in self.pair)
        return packets

    def grants(self, a, b):
        return {r: self.take(self.roles[r].witness(a[r], b[r], self.vote(r))) for r in self.pair}

    def deliver(self):
        a = self.sender()
        b = self.receiver(a)
        grants = self.grants(a, b)
        self.grant_fixture = dict(grants)
        plaintext = self.roles["B"].release(grants)
        end = clock()
        need(plaintext == self.data and self.approved == list("AB" + self.pair))
        need(len(self.wire) == 49 and sum(f for n, f in self.wire) == 47)
        return dict(
            pair=self.pair,
            n=len(self.data),
            digest=H(plaintext).hex(),
            elapsed_ms=ms(self.start, end),
            generated=sum(n for n, f in self.wire),
            routed=sum(n for n, f in self.wire if f),
            consent_count=len(self.approved),
        )

    def retire_pending(self, delay=False):
        # The operation has reached the pair proposal, before any approval request.
        pending = {r: self.request(r) for r in "AB" + self.pair}
        through = self.e.epoch
        start = clock()
        signature = self.lab.issuer._sign(cutoff(self.e.issuer, through))
        signed = clock()

        def send(r):
            accepted = None
            if delay and r == "A":
                time.sleep(0.100)
                sig = self.services[r].approve(pending[r])
                from dual import countersigned

                verify(
                    self.e.keeper(r), sig, countersigned(self.e.domain, r, pending[r]["Primary"])
                )
                accepted = clock()
            dispatched = clock()
            self.services[r].retire(through, signature)
            return accepted, dispatched, clock()

        with ThreadPoolExecutor(max_workers=5) as pool:
            jobs = {r: pool.submit(send, r) for r in ROLES}
            for journal in self.lab.db.values():
                journal.retire(through, signature)
            durable = clock()
            observed = {r: j.result() for r, j in jobs.items()}
            end = clock()
        if delay:
            need(signed + 100_000_000 <= observed["A"][0] <= observed["A"][1])
        refused(Rejected, self.sender)
        need(self.roles["A"].state == "dead" and not self.approved)
        for r in ROLES:
            need(not self.lab.db[r].live(self.e.domain))
        for r, req in pending.items():
            refused(Denied, self.services[r].approve, req)
        return dict(
            epoch=through,
            pair=self.pair,
            signature_ms=ms(start, signed),
            durable_ms=ms(start, durable),
            dispatch_ms={r: ms(start, x[1]) for r, x in observed.items()},
            ack_ms={r: ms(start, x[2]) for r, x in observed.items()},
            all_confirmed_ms=ms(start, end),
            delayed_approval_ms=ms(start, observed["A"][0]) if delay else None,
            pending_sender_refused=True,
            post_cutoff_signing_refusals=len(pending),
        )


def run(argv, folder, remote, count):
    positives = []
    retirements = []
    with ExitStack() as top:
        lab = Lab(folder, argv, top)
        for pair in ("12", "13", "23"):
            for n in (1, 1063, 4092):
                with ExitStack() as stack:
                    op = Operation(lab, stack)
                    op.prepare(pair, n)
                    positives.append(op.deliver())
                    refused(Denied, op.services["A"].approve, op.requests["A"])
                    need(op.roles["B"].state == "spent" and set(op.grant_fixture) == set(pair))
                    refused(Rejected, op.roles["B"].release, dict(op.grant_fixture))
                    need(op.roles["B"].state == "dead")
        print("PASS nine releases, signer replays and terminal deliveries", flush=True)
        for i in range(count + 1):
            with ExitStack() as stack:
                op = Operation(lab, stack)
                op.prepare(("12", "13", "23")[i % 3])
                result = op.retire_pending(i == count)
                if i < count:
                    retirements.append(result)
                else:
                    delayed = result
                lab.reopen()
                for db in lab.db.values():
                    need(db.floor == op.e.epoch)
                    refused(Rejected, db.install, op.e, op.sig)
            if (i + 1) % 10 == 0:
                print("Retirements", i + 1, flush=True)
        for pair in ("12", "13", "23"):
            with ExitStack() as stack:
                op = Operation(lab, stack)
                op.prepare(pair, 4092)
                op.deliver()
    values = sorted(x["all_confirmed_ms"] for x in retirements)
    summary = dict(
        n=count,
        median_ms=statistics.median(values),
        p95_ms=values[math.ceil(0.95 * count) - 1],
        maximum_ms=values[-1],
    )
    print("PASS three fresh operations after retirement", summary, flush=True)
    return dict(
        host=platform.system(),
        python=platform.python_version(),
        remote=remote,
        positive=positives,
        replays_denied=9,
        repeat_release_denied=9,
        repeat_input="same two encrypted grants",
        post_recovery_pairs=["12", "13", "23"],
        summary=summary,
        retirements=retirements,
        delay_control=delayed,
    )


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("output", type=Path)
    ap.add_argument("--ssh")
    ap.add_argument("--trials", type=int, default=30)
    a = ap.parse_args()
    need(1 <= a.trials <= 1000)
    with tempfile.TemporaryDirectory(dir=a.output.resolve().parent) as tmp:
        report = run(command(a.binary, a.ssh), Path(tmp), bool(a.ssh), a.trials)
    with a.output.open("x") as f:
        json.dump(report, f, indent=2)
