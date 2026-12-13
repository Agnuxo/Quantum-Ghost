"""QG22 signed enrollment and lifecycle. MIT. Francisco Angulo de Lafuente.
Each participant must have an authenticated trust bootstrap and a serialized, protected journal.
"""

from pathlib import Path
import sys
import sqlite3
import time
from dataclasses import dataclass

from parties import H, ROLES, PAIRS, Party, exact, need, roster, u32, Rejected
from suite import sign_slh, verify, slh, mldsa, h

PK = 2000


def u64(n):
    need(type(n) is int and 0 < n < 2**62)
    return n.to_bytes(8, "big")


def epoch_bytes(n):
    need(type(n) is int and 0 < n < 2**32)
    return u32(n)


def cutoff(issuer, through):
    return b"QG22/retire" + H(exact(issuer, PK)) + epoch_bytes(through)


def permit(domain, tx, z, limit):
    return b"QG22/allow" + exact(domain, 32) + exact(tx, 32) + exact(z, 32) + u64(limit)


@dataclass(frozen=True)
class Enrollment:
    issuer: bytes
    policy: bytes
    epoch: int
    expiry: int
    keys: tuple
    seats: bytes
    intent: bytes

    def __post_init__(self):
        need(exact(self.seats, 2) in (b"12", b"13", b"23"))
        exact(self.intent, 32)
        epoch_bytes(self.epoch)
        u64(self.expiry)
        need(type(self.keys) is tuple and len(self.keys) == 8)
        all_keys = (self.issuer, self.policy, *self.keys)
        need(len(set(exact(k, PK)[:1952] for k in all_keys)) == 10)
        need(len(set(k[1952:] for k in all_keys)) == 10)

    @property
    def pins(self):
        return {r: self.keys[2 * i : 2 * i + 2] for i, r in enumerate(ROLES)}

    @property
    def message(self):
        return (
            b"QG22/roster"
            + epoch_bytes(self.epoch)
            + u64(self.expiry)
            + H(self.issuer)
            + H(self.policy)
            + self.seats
            + self.intent
            + b"".join(self.keys)
        )

    @property
    def domain(self):
        return H(self.message)

    def session(self, nonce):
        return H(b"QG22/session", self.domain, exact(nonce, 32))


class Journal:
    """Single serialized writer. Store public hashes and floor. Never restore an active lease."""

    def __init__(
        self,
        path,
        issuer,
        policy,
        *,
        physical,
        create=False,
        wall=time.time,
        steady=time.monotonic
    ):
        need(type(physical) is str and len(physical) == 1 and physical in "AB123")
        self.physical = physical
        self.issuer = exact(issuer, PK)
        self.policy = exact(policy, PK)
        need(issuer[:1952] != policy[:1952] and issuer[1952:] != policy[1952:])
        self.active = None
        self.failed = False
        self.wall, self.steady = wall, steady
        self.last = wall(), steady()
        path = Path(path).resolve()
        if create:
            path.touch(exist_ok=False)
        self.db = sqlite3.connect(
            path.as_uri() + "?mode=rw", uri=True, isolation_level=None
        )
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            anchor = H(b"QG22/bootstrap", issuer, policy, physical.encode())
            if create:
                self.db.execute(
                    "CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), anchor BLOB NOT NULL, floor INTEGER NOT NULL)"
                )
                self.db.execute(
                    "CREATE TABLE seen (fingerprint BLOB PRIMARY KEY NOT NULL)"
                )
                self.db.execute("INSERT INTO state VALUES(1,?,0)", (anchor,))
            previous, self.floor = self.db.execute(
                "SELECT anchor,floor FROM state WHERE id=1"
            ).fetchone()
            need(
                previous == anchor
                and type(self.floor) is int
                and 0 <= self.floor < 2**32
            )
            self.anchor = anchor
        except Exception:
            self.close()
            raise

    def close(self):
        self.active = None
        self.failed = True
        self.db.close()

    def _time(self):
        try:
            w, m = self.wall(), self.steady()
            need(not self.failed and w >= self.last[0] and m >= self.last[1])
            self.last = w, m
            return w, m
        except Exception:
            self.active = None
            self.failed = True
            raise

    def _record(self, e, keys=()):
        need(not self.failed and e >= self.floor)
        fingerprints = [(H(k),) for item in keys for k in (item[:1952], item[1952:])]
        try:
            self.db.execute("BEGIN IMMEDIATE")
            if any(
                self.db.execute("SELECT 1 FROM seen WHERE fingerprint=?", f).fetchone()
                for f in fingerprints
            ):
                self.db.rollback()
                raise Rejected("Previously enrolled credential")
            self.active = None
            cur = self.db.execute(
                "UPDATE state SET floor=? WHERE id=1 AND anchor=? AND floor=?",
                (e, self.anchor, self.floor),
            )
            if cur.rowcount != 1:
                raise RuntimeError("Concurrent writer or changed store")
            self.db.executemany("INSERT INTO seen VALUES(?)", fingerprints)
            self.db.commit()
            self.floor = e
        except Rejected:
            raise
        except Exception:
            self.failed = True
            self.active = None
            self.db.rollback()
            raise

    def install(self, record, sig):
        need(
            type(record) is Enrollment
            and self.physical in "AB" + record.seats.decode("ascii")
            and record.issuer == self.issuer
            and record.policy == self.policy
            and record.epoch > self.floor
        )
        verify(self.issuer, sig, record.message)
        w, m = self._time()
        need(w < record.expiry)
        self._record(record.epoch, record.keys)
        self.active = (record.domain, record.expiry, m + min(60, record.expiry - w))
        need(self.live(record.domain))

    def retire(self, through, sig):
        verify(self.issuer, sig, cutoff(self.issuer, through))
        need(through >= self.floor)
        self._record(through)

    def live(self, domain):
        if self.active is None or self.failed:
            return False
        w, m = self._time()
        current, end, stop = self.active
        if w >= end or m >= stop:
            self.active = None
            return False
        return current == domain


class Custodian:
    """One local approval authority. Call only from a serialized host."""

    def __init__(self, r):
        need(r in tuple(ROLES))
        self.role = r
        self.public, self._key = slh.keygen()
        self.spent = False

    def __getstate__(self):
        raise TypeError("private custodian")

    def attach(self, e, db):
        need(
            not hasattr(self, "db")
            and db.physical == ("AB" + e.seats.decode("ascii"))[ROLES.index(self.role)]
            and e.pins[self.role][1][1952:] == self.public
            and db.live(e.domain)
        )
        self.db = db
        self.e = e

    def sign(
        self,
        *,
        Nonce,
        Manifest,
        Challenge,
        Digest,
        Hashes,
        Pair,
        Limit,
        Signature,
        Primary
    ):
        e, r = self.e, self.role
        need(not self.spent and self.db.live(e.domain))
        tx = e.session(Nonce)
        need(exact(Pair, 2) == b"12" and r.encode() in b"AB" + Pair)
        scope = H(b"QG22/scope", roster(e.epoch, e.pins), tx, exact(Manifest, 160))
        z = H(
            b"QG22/release",
            scope,
            exact(Challenge, 32),
            exact(Digest, 32),
            exact(Hashes, 64),
            Pair,
        )
        m = b"QG22/vote" + r.encode() + z
        mldsa.MLDSA65PublicKey.from_public_bytes(e.pins[r][1][:1952]).verify(
            exact(Primary, 3309), m
        )
        need(self.db.wall() < Limit <= e.expiry)
        verify(e.policy, Signature, permit(e.domain, tx, z, Limit))
        self.spent = True
        secret, self._key = self._key, None
        counter = sign_slh(secret, b"QG22/second" + h(m, Primary))
        need(self.db.live(e.domain) and self.db.wall() < Limit)
        return counter

    def close(self):
        self._key = None
        self.spent = True


class Stream:
    """Each endpoint keeps its own stream ID, count and ordered commit history."""

    def __init__(self, stream_id, count):
        self.stream_id = exact(stream_id, 32)
        self.count = int.from_bytes(epoch_bytes(count), "big")
        self.index = 0
        self.previous = bytes(32)
        self.pending = None

    def start(self):
        need(self.index < self.count and self.pending is None)
        self.pending = H(
            b"QG22/chunk",
            self.stream_id,
            u32(self.count),
            u32(self.index),
            self.previous,
        )
        return self.pending

    def commit(self, nonce, release):
        need(exact(nonce, 32) == self.pending)
        self.previous = H(b"QG22/chain", nonce, exact(release, 32))
        self.index += 1
        self.pending = None

    def finish(self):
        need(self.index == self.count and self.pending is None)
        return self.previous


def chunks(data):
    need(type(data) is bytes and 0 < len(data) <= 4092 * (2**32 - 1))
    for pos in range(0, len(data), 4092):
        yield data[pos : pos + 4092]
