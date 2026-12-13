"""QGC1 research profile over QGL2. MIT. Francisco Angulo de Lafuente.
Each participant must have an authenticated trust bootstrap and a serialized, protected journal.
"""

from pathlib import Path
import sys
import sqlite3
import time
from dataclasses import dataclass

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "quorum"), str(ROOT / "assurance")]
from quorum import H, ROLES, PAIRS, Party, verify, exact, need, roster, u32, Rejected
from compact import Scheduled

SIG = 3309
PK = 1952


def u64(n):
    need(type(n) is int and 0 < n < 2**62)
    return n.to_bytes(8, "big")


def epoch_bytes(n):
    need(type(n) is int and 0 < n < 2**32)
    return u32(n)


def cutoff(issuer, through):
    return b"QGC1/retire" + H(exact(issuer, PK)) + epoch_bytes(through)


def countersigned(domain, role, primary):
    need(role in tuple(ROLES))
    return b"QGC1/cosign" + exact(domain, 32) + role.encode() + H(exact(primary, SIG))


def permit(domain, tx, z, limit):
    return b"QGC1/allow" + exact(domain, 32) + exact(tx, 32) + exact(z, 32) + u64(limit)


@dataclass(frozen=True)
class Enrollment:
    issuer: bytes
    policy: bytes
    epoch: int
    expiry: int
    keys: tuple

    def __post_init__(self):
        epoch_bytes(self.epoch)
        u64(self.expiry)
        need(type(self.keys) is tuple and len(self.keys) == 15)
        all_keys = (self.issuer, self.policy, *self.keys)
        need(len(set(exact(k, PK) for k in all_keys)) == 17)

    @property
    def pins(self):
        return {r: self.keys[2 * i : 2 * i + 2] for i, r in enumerate(ROLES)}

    @property
    def message(self):
        return (
            b"QGC1/roster"
            + epoch_bytes(self.epoch)
            + u64(self.expiry)
            + H(self.issuer)
            + H(self.policy)
            + b"".join(self.keys)
        )

    @property
    def domain(self):
        return H(self.message)

    def keeper(self, role):
        need(role in tuple(ROLES))
        return self.keys[10 + ROLES.index(role)]

    def session(self, nonce):
        return H(b"QGC1/session", self.domain, exact(nonce, 32))


class Journal:
    """Single serialized writer. Store public hashes and floor. Never restore an active lease."""

    def __init__(
        self, path, issuer, policy, *, create=False, wall=time.time, steady=time.monotonic
    ):
        self.issuer = exact(issuer, PK)
        self.policy = exact(policy, PK)
        need(issuer != policy)
        self.active = None
        self.failed = False
        self.wall, self.steady = wall, steady
        self.last = wall(), steady()
        path = Path(path).resolve()
        if create:
            path.touch(exist_ok=False)
        self.db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None)
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            anchor = H(b"QGC1/bootstrap", issuer, policy)
            if create:
                self.db.execute(
                    "CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), anchor BLOB NOT NULL, floor INTEGER NOT NULL)"
                )
                self.db.execute("CREATE TABLE seen (fingerprint BLOB PRIMARY KEY NOT NULL)")
                self.db.execute("INSERT INTO state VALUES(1,?,0)", (anchor,))
            previous, self.floor = self.db.execute(
                "SELECT anchor,floor FROM state WHERE id=1"
            ).fetchone()
            need(previous == anchor and type(self.floor) is int and 0 <= self.floor < 2**32)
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
        fingerprints = [(H(k),) for k in keys]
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


class Channel(Scheduled):
    def __init__(self, *args):
        super().__init__(*args)
        self.table = tuple(
            tuple((6784 if n == 3456 else n, last) for n, last in rows) for rows in self.table
        )


class DualParty(Party):
    """Both signatures travel inside the encrypted approval records.
    Verify the countersignature at the receiving party independently of the sender.
    """

    def __init__(self, role, key, record, nonce, journal):
        need(role in tuple(ROLES) and type(record) is Enrollment)
        domain = record.domain
        root = roster(record.epoch, record.pins)
        super().__init__(
            role,
            key,
            record.pins,
            record.epoch,
            record.session(nonce),
            lambda seen: seen == root and journal.live(domain),
        )
        self.record = record
        self.extra = None
        for pair in PAIRS:
            if role in pair:
                other = pair.replace(role, "")
                self.links[other].abort()
                self.links[other] = Channel(
                    pair,
                    "I" if role == pair[0] else "R",
                    key,
                    self.pins[other][0],
                    b"QGC1" + pair.encode() + domain + self.tx,
                )

    def _check(self, role, primary, counter):
        verify(self.record.keeper(role), counter, countersigned(self.record.domain, role, primary))

    def _approve(self, approve):
        def dual(message, fields):
            primary, counter = approve(message, fields)
            self._check(self.role, primary, counter)
            self.extra = exact(counter, SIG)
            return primary

        return super()._approve(dual)

    def _send(self, peer, step, body, final=False):
        if step in (4, 5, 6):
            body += exact(self.extra, SIG)
        return super()._send(peer, step, body, final)

    def _read(self, peer, step, packet, n, final=False):
        if step not in (4, 5, 6):
            return super()._read(peer, step, packet, n, final)
        raw = super()._read(peer, step, packet, n + SIG, final)
        self._check(peer, raw[n - SIG : n], raw[n:])
        return raw[:n]
