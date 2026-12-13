"""Count actual approval reads, assigned fan-out and post-link failure. MIT."""

import sys, json, os
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from lab import fixture, execute
from qgf4 import need, Rejected, fingerprint
from parties import Party


def schedule(changes):
    pairs = ["12", "13", "23"][: 1 + changes]
    switches = []
    observed = []
    used = []

    def consent(ev):
        used.append(ev.pair)
        observed.append([])
        return True

    def stage(phase, i, seats):
        if phase == "first_grant" and len(switches) < changes:
            switches.append(seats)

    original = Party._resolve

    def count(role, key, ref, blob):
        out = original(role, key, ref, blob)
        observed[-1].append(len(blob))
        return out

    with fixture() as (g, s, src, dst):
        with patch.object(Party, "_resolve", new=count):
            row = execute(
                g,
                s,
                src,
                dst,
                consent=consent,
                available=lambda: pairs[len(switches)],
                observe=stage,
            )
        need(
            fingerprint(dst) == s.expected
            and used == pairs
            and row["control"] == 94181 * len(used)
        )
        need(observed == [[39001] * 3] * changes + [[39001] * 5])
        return dict(
            attempts=used,
            attachment_resolutions=list(map(len, observed)),
            planned_direct=row["unicast"],
            unresolved_approval_allowance=changes * 78002,
            control=row["control"],
        )


def cleanup():
    with fixture(live="13") as (g, s, src, dst):
        real = Path.unlink

        def fail(p, *a, **kw):
            if p.name.startswith(".qg-stage-") and dst.is_file():
                raise PermissionError("deliberate test fault")
            return real(p, *a, **kw)

        try:
            with patch.object(Path, "unlink", new=fail):
                execute(g, s, src, dst)
        except PermissionError as e:
            need(str(e) == "deliberate test fault")
        else:
            raise AssertionError("Expected cleanup fault")
        (private,) = src.parent.glob(".qg-stage-*")
        need(os.path.samefile(private, dst) and fingerprint(dst) == s.expected)
        for store in g.stores:
            need(
                store.db.execute(
                    "SELECT phase FROM jobs WHERE token=?", (s.token,)
                ).fetchall()
                == [("committed",)]
            )
        try:
            execute(g, s, src, src.parent / "another")
        except Rejected:
            pass
        else:
            raise AssertionError("Unexpected second publication")
        return dict(
            error=True,
            final_name=True,
            private_link=True,
            same_file=True,
            both_committed=True,
            retry_denied=True,
        )


if __name__ == "__main__":
    result = dict(delivery=[schedule(i) for i in (0, 1, 2)], cleanup=cleanup())
    with open(sys.argv[1], "x") as f:
        json.dump(result, f, indent=2)
    print("PASS", result)
