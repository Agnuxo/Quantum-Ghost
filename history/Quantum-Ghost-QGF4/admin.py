"""Separate administrative cancellation connection for QGF4. Local trusted callers only. MIT."""

from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
import sqlite3
from qgf4 import Store, Guard, Rejected, exact, need


@dataclass(frozen=True)
class Cancellation:
    """Capture only file-store addresses and the public pin in the owner's thread."""

    left: Path
    right: Path
    anchor: bytes

    @classmethod
    def from_guard(cls, g):
        need(type(g) is Guard)
        left, right = g.stores
        return cls(left.path, right.path, left.anchor)

    def cancel(self, token):
        """Open stores in the calling thread. Never transfer live SQLite handles."""
        exact(token, 32)
        count = 0
        for path, side in ((self.left, "left"), (self.right, "right")):
            try:
                with closing(Store(path, self.anchor, side)) as record:
                    record.stop(token)
                    if record.revoked(token):
                        count += 1
            except (sqlite3.Error, Rejected, OSError):
                continue
        return count == 2
