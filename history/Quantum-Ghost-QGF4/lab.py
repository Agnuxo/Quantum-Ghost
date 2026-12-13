"""Synthetic fixtures only. Do not expose a lab to network callers. MIT."""

import sys, tempfile, hashlib
from pathlib import Path
from contextlib import ExitStack, contextmanager
from time import time
from qgf4 import (
    Lab,
    Guard,
    Store,
    Ledger,
    Intent,
    authority,
    rand,
    PAIRS,
    fingerprint,
    need,
    Operation,
    H,
)
from strict import transfer as control_transfer


def sample(n):
    return (bytes(4) + (bytes(range(256)) * ((n + 255) // 256))[4:])[:n]


def open_stores(lab, path, stack, audience, create=False):
    a = authority(lab)

    def own(db):
        stack.callback(db.close)
        return db

    ledger = own(Ledger(path / "page.db", a, create=create))
    stores = [
        own(Store(path / (side + ".db"), a, side, create=create))
        for side in ("left", "right")
    ]
    return Guard(lab, ledger, *stores, audience)


@contextmanager
def fixture(n=63, live="123", pairs=PAIRS):
    with tempfile.TemporaryDirectory() as t, ExitStack() as stack:
        path = Path(t)
        lab = Lab(path, stack, available=live, allowed=pairs)
        src = path / "src"
        src.write_bytes(sample(n))
        dest = path / "out"
        spec = Intent(
            rand(32), rand(32), fingerprint(src), n, int(time()) + 3600, pairs
        )
        guard = open_stores(lab, path, stack, spec.audience, True)
        yield guard, spec, src, dest


def execute(g, s, src, dst, **kw):
    return g.transfer(
        s,
        src,
        dst,
        kw.pop("consent", lambda decision: True),
        kw.pop("available", lambda: g.lab.available),
        **kw
    )


def control(g, s, src, dst, pair):
    def create(lab, stack, nonce):
        return Operation(lab, stack, nonce, seats=pair, intent=H(b"QG22/stream", nonce))

    def approve(*args):
        return True

    return control_transfer(g.lab, src, dst, approve, s.expected, selected=create)
