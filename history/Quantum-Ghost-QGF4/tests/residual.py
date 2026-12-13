"""Supplemental adverse controls for the administrator and private staging. MIT."""

import sys, tempfile, os, subprocess, hashlib, time, json
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from admin import Cancellation
from lab import fixture, execute, open_stores, Lab
from qgf4 import Rejected, need, rand, Intent, fingerprint
from dataclasses import replace


def crash(p, point):
    with ExitStack() as stack:
        lab = Lab(p, stack, available="12")
        g = open_stores(lab, p, stack, rand(32), True)
        source = p / "in"
        source.write_bytes(b"synthetic test material")
        s = Intent(
            rand(32),
            g.audience,
            fingerprint(source),
            source.stat().st_size,
            int(time.time()) + 600,
        )

        def observe(evt, *args):
            if point == "publishing" and evt == point:
                os._exit(38)

        real = os.fsync

        def delayed(fd):
            real(fd)
            if point == "synced":
                os._exit(38)

        with patch("os.fsync", side_effect=delayed):
            execute(g, s, source, p / "out", observe=observe)
        raise AssertionError("Expected child exit")


def run():
    data = {}
    with fixture(live="13") as (g, s, src, dst), ThreadPoolExecutor(1) as pool:
        channel = Cancellation.from_guard(g)
        default = pool.submit(g.cancel, s.token).result(20)
        states = [v.revoked(s.token) for v in g.stores]
        need(not default and states == [False, False])
        flags = []

        def stop(phase, *args):
            if phase == "first_grant":
                flags.append(pool.submit(channel.cancel, s.token).result(20))

        try:
            execute(g, s, src, dst, observe=stop)
        except Rejected:
            pass
        else:
            raise AssertionError("Expected failure after concurrent stop")
        need(
            flags == [True]
            and all(v.revoked(s.token) for v in g.stores)
            and not dst.exists()
        )
        wrong = replace(channel, anchor=rand(32))
        need(not pool.submit(wrong.cancel, rand(32)).result(20))
        data["thread"] = dict(
            shared_connection=[default, *states],
            own_connections=[True, True, True],
            published=False,
            wrong_anchor=False,
        )
    for point in ("publishing", "synced"):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)
            code = subprocess.run(
                [sys.executable, "-B", __file__, "crash", t, point], timeout=150
            ).returncode
            need(code == 38 and not (p / "out").exists())
            items = list(p.glob(".qg-stage-*"))
            need(len(items) == 1)
            match = fingerprint(items[0]) == fingerprint(p / "in")
            if point == "synced":
                need(match)
            data[point] = dict(
                exit_code=code,
                private_names=1,
                bytes=items[0].stat().st_size,
                complete_match=match,
                final_name=False,
            )
    observed = []
    for site in range(1, 5):
        with fixture(live="12") as (g, s, src, dst):
            calls = []
            now = time.time()

            def transient():
                if (
                    sys._getframe(1).f_code.co_name == "clock"
                    and sys._getframe(2).f_code.co_name == "permit_live"
                ):
                    calls.append(True)
                    if len(calls) == site:
                        return now - 1
                return now

            with patch("qgf4.time", transient):
                try:
                    execute(g, s, src, dst)
                except Rejected:
                    pass
                else:
                    raise AssertionError("Transient backward clock accepted")
            need(len(calls) == site and not dst.exists())
            observed.append(site)
    data["transient_regressions_denied"] = observed
    return data


if __name__ == "__main__":
    if sys.argv[1] == "crash":
        crash(Path(sys.argv[2]), sys.argv[3])
    else:
        d = run()
        with open(sys.argv[1], "x") as f:
            json.dump(d, f, indent=2)
        print(d)
