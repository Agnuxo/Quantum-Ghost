"""Authorized local laboratory path with per-role journals. Synthetic permits only.
Francisco Angulo de Lafuente. MIT. No network service or physical custody.
"""

from pathlib import Path
from contextlib import ExitStack
import time, sys, json, tempfile
from secrets import choice
from policy import Enrollment, Journal, permit, cutoff, Custodian, Stream, chunks
from parties import H, ROLES, PAIRS, Party, need, rand, Identity, roster
from suite import mldsa

clock = time.perf_counter_ns


def ms(a, b):
    return round((b - a) / 1e6, 6)


class Lab:
    def __init__(self, tmp, stack):
        self.issuer, self.operator = Identity.generate(), Identity.generate()
        self.paths = {r: tmp / (r + ".sqlite") for r in ROLES}
        self.db = {}
        for r in ROLES:
            self.db[r] = self.open(r, True)
        stack.callback(self.close)
        self.epoch = 0

    def open(self, r, create=False):
        return Journal(
            self.paths[r], self.issuer.public, self.operator.public, create=create
        )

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
    def __init__(self, lab, stack, nonce=None):
        self.lab = lab
        self.services = {}
        self.transport = {r: Identity.generate() for r in ROLES}
        self.primary = {r: mldsa.MLDSA65PrivateKey.generate() for r in ROLES}
        self.services = {r: Custodian(r) for r in ROLES}
        for c in self.services.values():
            stack.callback(c.close)
        lab.epoch += 1
        e = Enrollment(
            lab.issuer.public,
            lab.operator.public,
            lab.epoch,
            int(time.time()) + 60,
            tuple(
                k
                for r in ROLES
                for k in (
                    self.transport[r].public,
                    self.primary[r].public_key().public_bytes_raw()
                    + self.services[r].public,
                )
            ),
        )
        self.e = e
        self.sig = lab.sign(e)
        for db in lab.db.values():
            db.install(e, self.sig)
        for r in ROLES:
            self.services[r].attach(e, lab.db[r])
        self.nonce = rand(32) if nonce is None else nonce
        root = roster(e.epoch, e.pins)

        def lease(db):
            return lambda seen: seen == root and db.live(e.domain)

        self.roles = {
            r: Party(
                r,
                self.transport[r],
                e.pins,
                e.epoch,
                e.session(self.nonce),
                lease(lab.db[r]),
            )
            for r in ROLES
        }
        for p in self.roles.values():
            stack.callback(p.abort)
        self.wire = []
        self.requests = {}
        self.approved = []

    def take(self, b, forward=True):
        self.wire.append((len(b), forward))
        return b

    def prepare(self, pair="12", n=31, *, data=None, consent=None):
        self.start = clock()
        self.pair = pair
        self.data = (
            data if data is not None else bytes((17 * i + 5) % 256 for i in range(n))
        )
        p = self.roles
        ids = []
        for i, j in PAIRS:
            one = self.take(p[i].handshake(j, "start"))
            two = self.take(p[j].handshake(i, "reply", one))
            three = self.take(p[i].handshake(j, "confirm", two))
            four = self.take(p[j].handshake(i, "finish", three))
            p[i].handshake(j, "accept", four)
            ids.append(H(b"QGF1/channel", one, two, three, four))
        self.manifest = b"".join(ids)
        for party in p.values():
            party.bind(self.manifest)
        request = self.take(p["B"].begin())

        def record(detail):
            need(
                detail["root"] == p["A"].root
                and detail["tx"] == self.e.session(self.nonce)
            )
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
            p["B"].collect(
                offers["B"], {i: r["B"] for i, r in records.items()}, pair.encode()
            )
        )
        b = p["B"]
        need(
            b.digest == self.intent
            and b.pair == pair.encode()
            and b.manifest == self.manifest
        )
        self.z = b.final
        self.limit = min(self.e.expiry, int(time.time()) + 30)
        need(consent is not None and consent(self.intent, self.z, self.nonce) is True)
        self.permit = self.lab.operator._sign(
            permit(self.e.domain, b.tx, self.z, self.limit)
        )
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
        primary = (identity or self.primary[r]).sign(b"QGF1/vote" + r.encode() + self.z)
        return dict(self.base, Primary=primary)

    def vote(self, r):
        def fn(message, detail):
            need(
                message == b"QGF1/vote" + r.encode() + self.z
                and detail["digest"] == self.intent
                and detail["manifest"] == self.manifest
            )
            req = self.request(r)
            self.requests[r] = req
            signature = self.services[r].sign(**req)
            self.approved.append(r)
            return req["Primary"] + signature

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
        return {
            r: self.take(self.roles[r].witness(a[r], b[r], self.vote(r)))
            for r in self.pair
        }

    def deliver(self):
        a = self.sender()
        b = self.receiver(a)
        grants = self.grants(a, b)
        self.grant_fixture = dict(grants)
        plaintext = self.roles["B"].release(grants)
        end = clock()
        self.result = plaintext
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


def transfer(lab, data, consent):
    # Buffer output until authenticated completion. The serialized fixture
    # supplies both endpoints with the same trusted stream descriptor.
    sid = rand(32)
    count = (len(data) + 4091) // 4092
    a, b = Stream(sid, count), Stream(sid, count)
    values = []
    releases = []
    for part in chunks(data):
        nonce = a.start()
        need(b.start() == nonce)
        with ExitStack() as stack:
            op = Operation(lab, stack, nonce)
            op.prepare(choice(("12", "13", "23")), data=part, consent=consent)
            releases.append(op.deliver())
            values.append(op.result)
            a.commit(nonce, op.roles["A"].final)
            b.commit(nonce, op.roles["B"].final)
    need(a.finish() == b.finish())
    return b"".join(values), releases
