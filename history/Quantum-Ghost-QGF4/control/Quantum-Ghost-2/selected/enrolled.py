"""Authorized local laboratory path with per-role journals. Synthetic permits only.
Francisco Angulo de Lafuente. MIT. No network service or physical custody.
"""

from pathlib import Path
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
import time, sys, json, tempfile
from secrets import choice
from policy import Enrollment, Journal, permit, cutoff, Custodian, Stream, chunks
from parties import H, ROLES, PAIRS, Party, need, rand, Identity, roster
from suite import mldsa

clock = time.perf_counter_ns


def ms(a, b):
    return round((b - a) / 1e6, 6)


class Lab:
    def __init__(
        self, tmp, stack, workers=4, *, available="123", allowed=("12", "13", "23")
    ):
        self.available = frozenset(available)
        self.allowed = frozenset(allowed)
        need(self.available <= set("123") and self.allowed <= {"12", "13", "23"})
        self.members = "AB" + "".join(sorted(self.available))
        self.pool = (
            stack.enter_context(ThreadPoolExecutor(max_workers=workers))
            if workers > 1
            else None
        )
        self.issuer, self.operator = Identity.generate(), Identity.generate()
        self.paths = {r: tmp / (r + ".sqlite") for r in self.members}
        self.db = {}
        for r in self.members:
            self.db[r] = self.open(r, True)
        stack.callback(self.close)
        self.epoch = 0

    def open(self, r, create=False):
        return Journal(
            self.paths[r],
            self.issuer.public,
            self.operator.public,
            physical=r,
            create=create,
        )

    def close(self):
        for db in self.db.values():
            db.close()

    def reopen(self):
        for r in self.members:
            self.db[r].close()
            self.db[r] = self.open(r)

    def sign(self, enrollment):
        return self.issuer._sign(enrollment.message)


class Operation:
    def __init__(self, lab, stack, nonce=None, *, seats, intent):
        need(seats in lab.allowed and set(seats) <= lab.available)
        need(type(intent) is bytes and len(intent) == 32)
        self.seats = seats
        self.members = ROLES
        self.address = dict(zip(ROLES, "AB" + seats))
        self.intent_id = intent
        self.db = {r: lab.db[k] for r, k in self.address.items()}
        self.lab = lab
        self.services = {}
        self.transport = {r: Identity.generate() for r in self.members}
        self.primary = {r: mldsa.MLDSA65PrivateKey.generate() for r in self.members}
        self.services = {r: Custodian(r) for r in self.members}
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
                for r in self.members
                for k in (
                    self.transport[r].public,
                    self.primary[r].public_key().public_bytes_raw()
                    + self.services[r].public,
                )
            ),
            seats.encode(),
            intent,
        )
        self.e = e
        self.sig = lab.sign(e)
        for db in self.db.values():
            db.install(e, self.sig)
        for r in self.members:
            self.services[r].attach(e, self.db[r])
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
                lease(self.db[r]),
            )
            for r in self.members
        }
        for p in self.roles.values():
            stack.callback(p.abort)
        self.wire = []
        self.objects = []
        self.requests = {}
        self.approved = []
        from threading import Lock

        self._receipt_lock = Lock()

    def jobs(self, roles, fn):
        if self.lab.pool is None:
            return {r: fn(r) for r in roles}
        pending = {r: self.lab.pool.submit(fn, r) for r in roles}
        try:
            return {r: v.result() for r, v in pending.items()}
        finally:
            # Join sibling work on every failure before the host aborts roles.
            from concurrent.futures import wait

            wait(pending.values())

    def handshake(self):
        p = self.roles
        first = self.jobs("AB", lambda i: p[i].batch(1))

        def respond(j):
            inputs = {
                k: (first[k[0]][0][k], first[k[0]][1]) for k in PAIRS if k[1] == j
            }
            return p[j].batch(2, inputs)

        second = self.jobs("B12", respond)
        for tag, group in (("offer", first), ("reply", second)):
            for role, (packets, blob) in group.items():
                self.objects.append((tag + role, len(blob), len(packets)))

        def confirm(i):
            return {
                k: p[i].handshake(k[1], "confirm", second[k[1]][0][k], second[k[1]][1])
                for k in PAIRS
                if k[0] == i
            }

        third = self.jobs("AB", confirm)

        def finish(j):
            return {
                k: p[j].handshake(k[0], "finish", third[k[0]][k])
                for k in PAIRS
                if k[1] == j
            }

        fourth = self.jobs("B12", finish)
        ids = []
        self.flights = {}
        for k in PAIRS:
            i, j = k
            p[i].handshake(j, "accept", fourth[j][k])
            frames = [first[i][0][k], second[j][0][k], third[i][k], fourth[j][k]]
            self.flights[k] = frames
            for b in frames:
                self.take(b)
            ids.append(H(b"QG22/channel", *frames))
        return ids

    def take(self, b, forward=True):
        self.wire.append((len(b), forward))
        return b

    def prepare(self, n=31, *, data=None, consent=None):
        pair = "12"
        need(self.seats.encode() == self.e.seats and self.intent_id == self.e.intent)
        self.start = clock()
        self.pair = pair
        self.data = (
            data if data is not None else bytes((17 * i + 5) % 256 for i in range(n))
        )
        p = self.roles
        ids = self.handshake()
        self.handshake_end = clock()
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
        records = {i: p[i].store(offers[i]) for i in "12"}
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
        primary = (identity or self.primary[r]).sign(b"QG22/vote" + r.encode() + self.z)
        return dict(self.base, Primary=primary)

    def vote(self, r):
        def fn(message, detail):
            need(
                message == b"QG22/vote" + r.encode() + self.z
                and detail["digest"] == self.intent
                and detail["manifest"] == self.manifest
            )
            req = self.request(r)
            signature = self.services[r].sign(**req)
            with self._receipt_lock:
                self.requests[r] = req
                self.approved.append(r)
            return req["Primary"] + signature

        return fn

    def sender(self):
        values = self.roles["A"].sender(self.proof, self.acks, self.vote("A"))
        self.objects.append(("voteA", len(self.roles["A"].attachment), 3))
        for r, v in values.items():
            self.take(v, r in "B" + self.pair)
        return values

    def receiver(self, values):
        packets = self.roles["B"].receiver(
            values["B"], self.roles["A"].attachment, self.vote("B")
        )
        self.objects.append(("voteB", len(self.roles["B"].attachment), 2))
        for r, v in packets.items():
            self.take(v, r in self.pair)
        return packets

    def grants(self, a, b):
        # Separate owners. Worker threads only consult in-memory leases.
        values = self.jobs(
            self.pair,
            lambda r: self.roles[r].witness(
                a[r],
                b[r],
                self.roles["A"].attachment,
                self.roles["B"].attachment,
                self.vote(r),
            ),
        )
        return {r: self.take(values[r]) for r in self.pair}

    def deliver(self):
        a = self.sender()
        b = self.receiver(a)
        grants = self.grants(a, b)
        self.grant_fixture = dict(grants)
        plaintext = self.roles["B"].release(grants)
        end = clock()
        self.result = plaintext
        need(
            plaintext == self.data
            and self.approved[:2] == list("AB")
            and sorted(self.approved[2:]) == list(self.pair)
        )
        need(len(self.wire) == 36 and all(f for n, f in self.wire))
        unique = sum(n for _, n, _ in self.objects)
        copies = sum(n * count for _, n, count in self.objects)
        forwarded = sum(n for n, flag in self.wire if flag)
        return dict(
            pair=self.seats,
            handshake_ms=ms(self.start, self.handshake_end),
            attachments=self.objects,
            unicast=forwarded + copies,
            n=len(self.data),
            digest=H(plaintext).hex(),
            elapsed_ms=ms(self.start, end),
            generated=sum(n for n, f in self.wire) + unique,
            routed=forwarded + unique,
            consent_count=len(self.approved),
        )
