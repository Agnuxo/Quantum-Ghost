"""Disposable fixtures. Never install a test issuer in production. MIT."""

from contextlib import contextmanager, ExitStack
from pathlib import Path
import tempfile, time, sys, json
from hashlib import sha384
from host import Lab, Intent, PAIRS, Guard, Store, Ledger, authority, rand, need, H
from device import Simulator, Issuer, register


def sample(n):
    return (bytes(4) + (bytes(range(256)) * ((n + 255) // 256))[4:])[:n]


@contextmanager
def browser():
    sim = Simulator()
    try:
        yield sim, register(sim)
    finally:
        sim.close()


@contextmanager
def fixture(auth, data, pair=None, path=None):
    with ExitStack() as stack:
        folder = (
            Path(stack.enter_context(tempfile.TemporaryDirectory()))
            if path is None
            else Path(path)
        )
        allowed = (pair,) if pair else PAIRS
        lab = Lab(folder, stack, allowed=allowed)
        endpoint, gate = auth
        lab.operator = Issuer(lab.operator, gate, endpoint)
        spec = Intent(
            rand(32),
            rand(32),
            sha384(data).digest(),
            lab.operator.device,
            len(data),
            int(time.time()) + 600,
            allowed,
        )
        anchor = authority(lab)

        def own(db):
            stack.callback(db.close)
            return db

        stores = [
            own(Store(folder / (s + ".db"), anchor, s, create=True))
            for s in ("left", "right")
        ]
        ledger = own(Ledger(folder / "job.db", anchor, create=True))
        g = Guard(lab, ledger, *stores, spec.audience)
        yield g, spec


def run(g, s, data, **kw):
    return g.transfer(
        s,
        data,
        kw.pop("consent", lambda decision: True),
        kw.pop("available", lambda: g.lab.available),
        **kw
    )


def write(file, data):
    with Path(file).open("x", encoding="utf-8", newline="\n") as out:
        json.dump(data, out, indent=2, allow_nan=False)
        out.write("\n")


if __name__ == "__main__":
    data = sample(1048576)
    with browser() as auth, fixture(auth, data, "12") as (g, s):
        clear, metrics = run(g, s, data)
        need(clear == data)
        print(metrics)
