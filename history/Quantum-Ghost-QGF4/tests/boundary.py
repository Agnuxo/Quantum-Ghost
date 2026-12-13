"""Supplemental review controls. MIT. All database files are disposable."""

from pathlib import Path
from contextlib import ExitStack, closing
import sys, json

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from qgf4 import Store, need, rand, Operation, Rejected
from lab import fixture


def run():
    data = []
    for live in ("12", "123"):
        with fixture(live=live) as (g, s, src, dst), ExitStack() as stack:
            dbs = (
                [g.ledger.db]
                + [v.db for v in g.stores]
                + [v.db for v in g.lab.db.values()]
            )
            names = {db.execute("PRAGMA database_list").fetchone()[2] for db in dbs}
            need(len(names) == len(live) + 5)
            op = Operation(g.lab, stack, seats="12", intent=rand(32))
            need(
                op.e.seats == b"12"
                and set(op.db) == set("AB12")
                and len(op.e.keys) == 8
            )
            store = g.stores[0]
            owner = rand(32)
            store.claim(s, owner)
            old = ("active", 0, bytes(32))
            need(store.read(s, owner) == old)
            try:
                store.transition(s, rand(32), old, ("fenced", 0, bytes(32)))
            except Rejected:
                pass
            else:
                raise AssertionError("Wrong owner accepted")
            with closing(Store(store.path, store.anchor, store.side)) as admin:
                need(admin.stop(s.token) and not admin.stop(s.token))
            need(store.read(s, owner) == ("revoked", 0, bytes(32)))
            g.lab.epoch = 2**32 - 1
            try:
                Operation(g.lab, stack, seats="12", intent=rand(32))
            except Rejected:
                need(g.lab.epoch == 2**32)
            else:
                raise AssertionError("Exhausted enrollment counter accepted")
            data.append(
                dict(
                    available=live,
                    databases=len(names),
                    participants="AB12",
                    keys=len(op.e.keys),
                    epoch_exhaustion="denied",
                    wrong_owner="denied",
                    cross_connection_stop="revoked",
                )
            )
    return data


if __name__ == "__main__":
    data = run()
    with open(sys.argv[1], "x") as f:
        json.dump(data, f, indent=2)
    print("PASS", data)
