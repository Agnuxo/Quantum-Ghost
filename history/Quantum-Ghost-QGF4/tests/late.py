"""Check the binding, cancellation and last authorization boundary. MIT."""

import sys, json, time, os, sqlite3
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack, closing

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from qgf4 import (
    Store,
    Ledger,
    Lab,
    authority,
    Request,
    H,
    Rejected,
    need,
    rand,
    Guard,
    Operation,
)
from lab import fixture, execute, fingerprint
from dataclasses import replace
from tempfile import TemporaryDirectory


def expect_deny(fn, *args):
    try:
        fn(*args)
    except Rejected:
        return
    raise AssertionError("Expected refusal")


def run(pilot):
    data = {}
    with fixture(live="13") as (g, s, src, dst):
        real = os.fsync
        observed = []

        def delayed(fd):
            real(fd)
            fake.return_value = s.expires
            observed.append("at expiry")

        def consent(d):
            req = Request(
                H(b"QGF4/page", s.digest, bytes(4), d.nonce),
                s.audience,
                H(src.read_bytes()),
                s.pairs,
            )
            need(
                d.page == req.digest
                and d.digest != req.content
                and d.page != req.content
            )
            return True

        with patch("qgf4.time", return_value=time.time()) as fake, patch(
            "os.fsync", side_effect=delayed
        ):
            try:
                execute(g, s, src, dst, consent=consent)
            except Rejected:
                need(not pilot)
        need(observed == ["at expiry"] and dst.exists() == pilot)
        need(not list(src.parent.glob(".qg-stage-*")))
        data["late_sync"] = dict(
            output=dst.exists(),
            simulated_clock="expiry at fsync return",
            request_digest_checked=True,
        )
    with fixture(live="12") as (g, s, src, dst):
        with TemporaryDirectory() as t, ExitStack() as st:
            fresh = Lab(Path(t), st, available="12")
            need(authority(fresh) != authority(g.lab) and fresh.epoch == 0)
            a = g.stores[0]
            expect_deny(Store, a.path, authority(fresh), a.side)
            expect_deny(Ledger, src.parent / "page.db", authority(fresh))
            data["fresh_lab"] = "changed anchor denied"
    for policy in ("local",) if pilot else ("local", "both"):
        for restore in ("left", "right", "both"):
            with fixture(live="13") as (g, s, src, dst), ExitStack() as st:
                saved = [
                    st.enter_context(closing(sqlite3.connect(":memory:")))
                    for store in g.stores
                ]
                for store, db in zip(g.stores, saved):
                    store.db.backup(db)
                if policy == "local":
                    need(g.stores[0].stop(s.token))
                else:
                    need(g.cancel(s.token) and g.cancel(s.token))
                for store, db in zip(g.stores, saved):
                    if restore in (store.side, "both"):
                        db.backup(store.db)
                permitted = restore == "both" or policy == "local" and restore == "left"
                if permitted:
                    execute(g, s, src, dst)
                    need(fingerprint(dst) == s.expected)
                else:
                    expect_deny(execute, g, s, src, dst)
                data[policy + "-" + restore] = dst.exists()
                need(dst.exists() == permitted)
    if not pilot:
        with fixture() as (g, s, src, dst):
            g.stores[0].close()
            need(not g.cancel(s.token) and g.stores[1].revoked(s.token))
            data["partial_stop_acknowledged"] = False
        with fixture(live="13") as (g, s, src, dst):
            decisions = []

            def stop_before_link(fd):
                real(fd)
                decisions.append(g.cancel(s.token))

            with patch("os.fsync", side_effect=stop_before_link):
                expect_deny(execute, g, s, src, dst)
            need(decisions == [True] and not dst.exists())
            data["stop_at_flush_published"] = False
    return data


if __name__ == "__main__":
    data = run("--pilot" in sys.argv)
    with open(sys.argv[1], "x") as f:
        json.dump(data, f, indent=2)
    print("PASS", data)
