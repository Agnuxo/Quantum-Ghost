"""QGF4 strict host policy. MIT. Francisco Angulo de Lafuente.
A laboratory using the unmodified QG22 wire implementation. No network service.
"""

from pathlib import Path
from dataclasses import dataclass
from contextlib import ExitStack
from time import time, monotonic, perf_counter
from threading import Lock
from hashlib import sha384
import sys, sqlite3, os, hmac, tempfile, secrets

BASE = Path(__file__).resolve().parent / "control" / "Quantum-Ghost-2"
sys.path[:0] = [str(BASE / "selected"), str(BASE / "stream")]
from parties import H, rand, exact, need, Rejected, MAX, u32
from gate import Request, Ledger, PAIRS
from policy import Stream, permit, u64
from enrolled import Operation, Lab
from suite import MAGIC, SUITE
from files import fingerprint
from contextlib import contextmanager
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROFILE = b"QGF4"
need(MAGIC == b"QG22" and MAX == 4092)
need(
    SUITE
    == b"QG22/ML-KEM-768+HQC-192-pqcrypto1+X25519/ML-DSA-65+SLH-DSA-SHA2-192f/HKDF-SHA384/AES256GCM"
)


@dataclass(frozen=True)
class Intent:
    token: bytes
    audience: bytes
    expected: bytes
    size: int
    expires: int
    pairs: tuple = PAIRS
    version: bytes = PROFILE

    def __post_init__(self):
        exact(self.token, 32)
        exact(self.audience, 32)
        exact(self.expected, 48)
        need(exact(self.version, 4) == PROFILE and 0 < self.size <= MAX * (2**32 - 1))
        u64(self.size)
        u64(self.expires)
        need(
            type(self.pairs) is tuple
            and 0 < len(self.pairs) <= 3
            and all(type(p) is str for p in self.pairs)
        )
        need(tuple(p for p in PAIRS if p in self.pairs) == self.pairs)

    @property
    def digest(self):
        return H(
            b"QGF4/file",
            MAGIC,
            self.token,
            self.audience,
            self.expected,
            u64(self.size),
            u64(self.expires),
            bytes([len(self.pairs)]),
            "".join(self.pairs).encode("ascii"),
        )

    @property
    def count(self):
        return (self.size + MAX - 1) // MAX


def context(spec, run):
    return H(b"QGF4/stream", spec.digest, exact(run, 32))


def page_request(spec, nonce, index, payload):
    need(
        type(index) is int
        and 0 <= index < spec.count
        and len(payload) == min(MAX, spec.size - index * MAX)
    )
    return Request(
        H(b"QGF4/page", spec.digest, u32(index), exact(nonce, 32)),
        spec.audience,
        H(payload),
        spec.pairs,
    )


def binding(req, nonce, lease):
    return H(
        b"QGF4/strict",
        H(b"QG22/stream", exact(nonce, 32)),
        req.digest,
        exact(lease, 32),
    )


def authority(lab):
    return H(b"QG22/authority", lab.issuer.public, lab.operator.public)


@dataclass(frozen=True)
class Decision:
    file: Intent
    index: int
    nonce: bytes
    page: bytes
    pair: str
    domain: bytes
    lease: bytes
    digest: bytes
    statement: bytes


class Store:
    """One trusted durable writer. Records are permanent in this profile."""

    def __init__(self, path, anchor, side, *, create=False):
        self.path = Path(path).resolve()
        self.side = side
        need(side in ("left", "right"))
        self.anchor = exact(anchor, 32)
        if create:
            self.path.touch(exist_ok=False)
        self.db = sqlite3.connect(
            self.path.as_uri() + "?mode=rw", uri=True, isolation_level=None, timeout=5
        )
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            if create:
                self.db.execute(
                    "CREATE TABLE authority (id INTEGER PRIMARY KEY CHECK(id=1), a BLOB NOT NULL, side TEXT NOT NULL)"
                )
                self.db.execute(
                    "INSERT INTO authority VALUES(1,?,?)", (self.anchor, self.side)
                )
                self.db.execute(
                    "CREATE TABLE jobs (token BLOB NOT NULL PRIMARY KEY, digest BLOB NOT NULL, owner BLOB NOT NULL, phase TEXT NOT NULL, idx INTEGER NOT NULL, chain BLOB NOT NULL)"
                )
            need(
                self.db.execute("SELECT id,a,side FROM authority").fetchall()
                == [(1, self.anchor, self.side)]
            )
        except BaseException:
            self.close()
            raise

    def close(self):
        self.db.close()

    def claim(self, spec, owner):
        c = self.db.execute(
            "INSERT INTO jobs VALUES(?,?,?,'active',0,?) ON CONFLICT(token) DO NOTHING",
            (spec.token, spec.digest, exact(owner, 32), bytes(32)),
        )
        need(c.rowcount == 1)

    def stop(self, token):
        """A trusted administrative action. A zero return means the decision already closed."""
        c = self.db.execute(
            "INSERT INTO jobs VALUES(?,X'',X'','revoked',0,X'') ON CONFLICT(token) DO UPDATE SET phase='revoked' WHERE phase NOT IN ('committed','revoked')",
            (exact(token, 32),),
        )
        return c.rowcount == 1

    def revoked(self, token):
        return self.db.execute(
            "SELECT phase FROM jobs WHERE token=?", (exact(token, 32),)
        ).fetchone() == ("revoked",)

    def read(self, spec, owner):
        return self.db.execute(
            "SELECT phase,idx,chain FROM jobs WHERE token=? AND digest=? AND owner=?",
            (spec.token, spec.digest, owner),
        ).fetchone()

    def transition(self, spec, owner, old, new):
        c = self.db.execute(
            "UPDATE jobs SET phase=?,idx=?,chain=? WHERE token=? AND digest=? AND owner=? AND phase=? AND idx=? AND chain=?",
            (*new, spec.token, spec.digest, owner, *old),
        )
        need(c.rowcount == 1)


class Guard:
    def __init__(self, lab, ledger, left, right, audience):
        anchor = authority(lab)
        need(anchor == ledger.anchor == left.anchor == right.anchor)
        need(
            (left.side, right.side) == ("left", "right")
            and not os.path.samefile(left.path, right.path)
        )
        self.stores = (left, right)
        self.ledger = ledger
        self.lab = lab
        self.audience = exact(audience, 32)
        self.lock = Lock()

    def cancel(self, token):
        """Trusted operator only. Acknowledge only if both records confirm the stop."""
        exact(token, 32)
        confirmed = 0
        for store in self.stores:
            try:
                store.stop(token)
                if store.revoked(token):
                    confirmed += 1
            except sqlite3.Error:
                # The other store can still block the request. Never acknowledge only one.
                continue
        return confirmed == 2

    def transfer(self, spec, source, target, consent, available, *, observe=None):
        need(self.lock.acquire(False))
        try:
            need(
                type(spec) is Intent
                and self.audience == spec.audience
                and callable(available)
                and callable(consent)
            )
            need(all(p in self.lab.allowed for p in spec.pairs))
            need(
                Path(source).stat().st_size == spec.size and not os.path.lexists(target)
            )
            return _Run(self, spec, consent, available, observe).transfer(
                source, target
            )
        finally:
            self.lock.release()


class _Run:
    def __init__(self, guard, spec, consent, available, observe):
        self.guard = guard
        self.spec = spec
        self.approve = consent
        self.available = available
        self.observe = observe
        self.run = rand(32)
        self.sid = context(spec, self.run)
        self.left = Stream(self.sid, spec.count)
        self.right = Stream(self.sid, spec.count)
        self.state = ("active", 0, bytes(32))
        self.wall = time()
        self.end = monotonic() + spec.expires - self.wall
        self.counts = dict(
            consents=0,
            attempts=0,
            replacements=0,
            signers=0,
            unicast=0,
            single_copy=0,
            control=0,
            openings=0,
        )

    def clock(self):
        now = time()
        need(self.wall <= now < self.spec.expires and monotonic() < self.end)
        self.wall = now

    def permit_live(self, limit):
        self.clock()
        return self.wall < limit

    def live(self):
        self.clock()
        for store in self.guard.stores:
            need(store.read(self.spec, self.run) == self.state)

    def point(self, name, pair=""):
        if self.observe is not None:
            self.observe(name, self.state[1], pair)
        self.live()

    def advance(self, new):
        self.live()
        for store in self.guard.stores:
            self.clock()
            store.transition(self.spec, self.run, self.state, new)
        self.state = new
        self.live()

    def active(self):
        status = frozenset(self.available())
        need(status <= self.guard.lab.available)
        return status

    def release(self, i, data, nonce):
        req = page_request(self.spec, nonce, i, data)
        db = self.guard.ledger
        tried = db.excluded(req)
        while True:
            self.live()
            active = self.active()
            options = [p for p in req.pairs if p not in tried and set(p) <= active]
            need(bool(options))
            pair = secrets.choice(options)
            tried.add(pair)
            lease = db.start(req, pair)
            self.counts["attempts"] += 1
            with ExitStack() as stack:
                intent = binding(req, nonce, lease)
                op = Operation(self.guard.lab, stack, nonce, seats=pair, intent=intent)
                need(
                    op.e.intent == intent
                    and op.e.seats == pair.encode()
                    and op.nonce == nonce
                )

                def decide(d, z, n):
                    self.live()
                    need(n == nonce and op.e.intent == intent)
                    self.counts["consents"] += 1
                    ok = self.approve(
                        Decision(
                            self.spec, i, n, req.digest, pair, op.e.domain, lease, d, z
                        )
                    )
                    self.live()
                    return ok is True

                def lost(phase):
                    self.point(phase, pair)
                    # Only a positive availability reading can trigger replacement.
                    return not set(pair) <= self.active()

                def grant(slot):
                    return op.take(
                        op.roles[slot].witness(
                            a[slot],
                            b[slot],
                            op.roles["A"].attachment,
                            op.roles["B"].attachment,
                            op.vote(slot),
                        )
                    )

                decommission = False
                sealed = False
                try:
                    op.prepare(data=data, consent=decide)
                    if lost("prepared"):
                        decommission = True
                    else:
                        a = op.sender()
                        b = op.receiver(a)
                        if lost("voted"):
                            decommission = True
                        else:
                            g1 = grant("1")
                            if lost("first_grant"):
                                decommission = True
                    if decommission:
                        db.advance(req, lease, "aborted")
                        self.counts["replacements"] += 1
                        continue
                    self.live()
                    need(self.permit_live(op.limit))
                    db.advance(req, lease, "fenced")
                    sealed = True
                    self.advance(("fenced", i, self.state[2]))
                    self.point("fenced", pair)
                    need(set(pair) <= self.active() and self.permit_live(op.limit))
                    g2 = grant("2")
                    self.point("granted", pair)
                    need(self.permit_live(op.limit) and op.approved == list("AB12"))
                    out = op.roles["B"].release({"1": g1, "2": g2})
                    self.counts["openings"] += 1
                    self.point("opened", pair)
                    need(
                        self.permit_live(op.limit)
                        and out == data
                        and H(out) == req.content
                    )
                    need(len(op.wire) == 36 and all(f for n, f in op.wire))
                    need(op.roles["A"].final == op.roles["B"].final == op.z)
                    self.left.commit(nonce, op.roles["A"].final)
                    self.right.commit(nonce, op.roles["B"].final)
                    need(self.left.previous == self.right.previous)
                    db.advance(req, lease, "finished")
                    self.advance(("active", i + 1, self.left.previous))
                    return out
                except Exception:
                    if not sealed and not decommission:
                        db.advance(req, lease, "refused")
                    raise
                finally:
                    self.counts["signers"] += len(op.approved)
                    frames = sum(n for n, flag in op.wire if flag)
                    self.counts["unicast"] += frames + sum(
                        n * c for _, n, c in op.objects
                    )
                    self.counts["single_copy"] += frames + sum(
                        n for _, n, c in op.objects
                    )
                    self.counts["control"] += len(op.e.message) + len(op.sig)
                    if hasattr(op, "permit"):
                        self.counts["control"] += len(op.permit) + len(
                            permit(op.e.domain, op.roles["B"].tx, op.z, op.limit)
                        )

    @contextmanager
    def publication(self, target):
        """Final authorization after staging I/O and immediately before link dispatch."""
        dest = Path(target)
        need(not os.path.lexists(dest))
        fd, name = tempfile.mkstemp(prefix=".qg-stage-", dir=dest.parent)
        try:
            with os.fdopen(fd, "wb") as out:
                yield out
                out.flush()
                os.fsync(out.fileno())
            self.advance(("committed", self.spec.count, self.left.finish()))
            self.clock()
            os.link(name, dest)
        finally:
            Path(name).unlink(missing_ok=True)

    def transfer(self, source, target):
        """Adapted from QGF2.1 stream/strict.py. Both endpoint chains remain independent."""
        spec = self.spec
        self.clock()
        start = perf_counter()
        for store in self.guard.stores:
            store.claim(spec, self.run)
        self.point("claimed")
        key = rand(32)
        scratch = AESGCM(rand(32))

        def tag(i, data):
            return hmac.digest(key, u32(i) + data, "sha384")

        with open(
            source, "rb", buffering=0
        ) as inp, tempfile.TemporaryFile() as tags, tempfile.TemporaryFile() as waiting:
            digest = sha384()
            for i in range(spec.count):
                data = inp.read(MAX)
                need(len(data) == min(MAX, spec.size - i * MAX))
                need(tags.write(tag(i, data)) == 48)
                digest.update(data)
            need(not inp.read(1) and digest.digest() == spec.expected)
            inp.seek(0)
            tags.seek(0)
            digest = sha384()
            for i in range(spec.count):
                self.point("page")
                data = inp.read(MAX)
                need(len(data) == min(MAX, spec.size - i * MAX))
                need(hmac.compare_digest(tags.read(48), tag(i, data)))
                nonce = self.left.start()
                need(
                    nonce == self.right.start()
                    and self.state == ("active", i, self.left.previous)
                )
                out = self.release(i, data, nonce)
                digest.update(out)
                block = scratch.encrypt(i.to_bytes(12, "big"), out, self.sid)
                need(waiting.write(block) == len(block))
            need(
                not inp.read(1)
                and not tags.read(1)
                and self.left.finish() == self.right.finish()
                and digest.digest() == spec.expected
            )
            self.point("verified")
            waiting.seek(0)
            with self.publication(target) as dst:
                digest = sha384()
                for i in range(spec.count):
                    n = min(MAX, spec.size - i * MAX)
                    clear = scratch.decrypt(
                        i.to_bytes(12, "big"), waiting.read(n + 16), self.sid
                    )
                    need(len(clear) == n and dst.write(clear) == n)
                    digest.update(clear)
                need(not waiting.read(1) and digest.digest() == spec.expected)
                self.point("publishing")
        return dict(
            **self.counts,
            pages=spec.count,
            size=spec.size,
            sha384=digest.hexdigest(),
            seconds=perf_counter() - start
        )
