"""Signed roster retirement for one serialized QGL2 role per database.
Francisco Angulo de Lafuente. MIT. Use a separate authority per enrollment domain.
Only explicitly provision a new database once. Trusted storage and clocks are required.
"""

import sqlite3
import time
from pathlib import Path
from directory import message
from quorum import H, exact, need, roster, u32, verify


def retirement(through):
    """Invalidate every roster up to and including this epoch."""
    need(type(through) is int and 0 < through < 2**32)
    return b"QGL2/retire-through" + u32(through)


class Gate:
    def __init__(self, path, authority, *, provision=False, wall=time.time, mono=time.monotonic):
        self.authority = exact(authority, 1952)
        self.wall, self.mono = wall, mono
        self.last = (wall(), mono())
        self.active = None
        self.floor = 0
        self.failed = False
        path = Path(path).resolve()
        if provision:
            path.touch(exist_ok=False)
        self.db = sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, isolation_level=None)
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            if provision:
                self.db.execute(
                    "CREATE TABLE state (id INTEGER PRIMARY KEY CHECK(id=1), "
                    "issuer BLOB NOT NULL, floor INTEGER NOT NULL)"
                )
                self.db.execute("INSERT INTO state VALUES(1,?,0)", (H(self.authority),))
            issuer, epoch = self.db.execute("SELECT issuer,floor FROM state WHERE id=1").fetchone()
            need(issuer == H(self.authority) and type(epoch) is int and 0 <= epoch < 2**32)
            self.floor = epoch
        except Exception:
            self.close()
            raise

    def close(self):
        self.active = None
        self.failed = True
        self.db.close()

    def _time(self):
        w, m = self.wall(), self.mono()
        if not (w >= self.last[0] and m >= self.last[1]):
            self.failed = True
            self.active = None
        need(not self.failed)
        self.last = w, m
        return w, m

    def _advance(self, epoch):
        self.active = None
        try:
            self.db.execute("BEGIN IMMEDIATE")
            updated = self.db.execute(
                "UPDATE state SET floor=? WHERE id=1 AND issuer=? AND floor=?",
                (epoch, H(self.authority), self.floor),
            )
            need(updated.rowcount == 1)
            self.db.commit()
            self.floor = epoch
        except Exception:
            self.failed = True
            self.db.rollback()
            raise

    def install(self, epoch, pins, expiry, signature):
        need(epoch > self.floor)
        signed = message(epoch, pins, expiry)
        verify(self.authority, signature, signed)
        root = roster(epoch, pins)
        need(root == signed[-32:])
        now, steady = self._time()
        need(now < expiry)
        self._advance(epoch)
        self.active = (root, expiry, steady + (expiry - now))
        need(self(root))

    def retire(self, through, signature):
        verify(self.authority, signature, retirement(through))
        need(not self.failed and through >= self.floor)
        if through > self.floor:
            self._advance(through)
        else:
            # Equal epochs are already barred from reinstall, including on restart.
            self.active = None

    def __call__(self, root):
        if self.failed or self.active is None:
            return False
        try:
            wall, mono = self._time()
            current, expiry, deadline = self.active
            if wall < expiry and mono < deadline:
                return current == root
        except Exception:
            self.failed = True
        self.active = None
        return False
