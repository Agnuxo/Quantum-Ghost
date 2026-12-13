"""Laboratory controls for QGF4. Only synthetic data and throwaway databases. MIT."""

import sys, tempfile, time, sqlite3, json, os, itertools
from pathlib import Path
from dataclasses import replace
from contextlib import ExitStack, closing
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from qgf4 import Store, authority, Rejected, Intent, PAIRS, Guard, rand, need
from lab import fixture, execute, fingerprint, open_stores


def denied(fn, *args, errors=(Rejected,), **kw):
    try:
        fn(*args, **kw)
    except errors as e:
        return type(e).__name__
    raise AssertionError("Unexpected success")


def validation():
    checks = {}
    with fixture() as (g, s, src, dst):
        for name, change in [
            ("unknown profile", dict(version=b"QGF9")),
            ("old profile", dict(version=b"QG22")),
            ("short token", dict(token=bytes(31))),
            ("short audience", dict(audience=bytes(31))),
            ("short digest", dict(expected=bytes(32))),
            ("no pages", dict(size=0)),
            ("overflow", dict(size=4092 * 2**32)),
            ("invalid clock", dict(expires=True)),
            ("duplicate", dict(pairs=("12", "12"))),
            ("reverse", dict(pairs=("13", "12"))),
            ("unknown seat", dict(pairs=("14",))),
            ("empty", dict(pairs=())),
        ]:
            checks[name] = denied(replace, s, **change)
        for name, change in [
            ("audience mismatch", dict(audience=rand(32))),
            ("expired at entry", dict(expires=int(time.time()))),
            ("size mismatch", dict(size=99)),
            ("input mismatch", dict(expected=bytes(48))),
        ]:
            decisions = []
            checks[name] = denied(
                execute,
                g,
                replace(s, token=rand(32), **change),
                src,
                dst,
                consent=lambda e: decisions.append(e),
            )
            need(not decisions and not dst.exists())
        a, b = g.stores
        checks["wrong store identity"] = denied(Store, a.path, a.anchor, "right")
        checks["wrong root"] = denied(Store, a.path, rand(32), "left")
        checks["missing record store"] = denied(
            Store,
            src.parent / "missing.db",
            a.anchor,
            "left",
            errors=(sqlite3.OperationalError,),
        )
        checks["aliased stores"] = denied(Guard, g.lab, g.ledger, a, a, s.audience)
        dst.write_bytes(b"untouched")
        checks["existing destination"] = denied(execute, g, s, src, dst)
        need(dst.read_bytes() == b"untouched")
    with fixture(live="13", pairs=("13",)) as (g, s, src, dst):
        checks["broader allowlist"] = denied(
            execute, g, replace(s, pairs=PAIRS), src, dst
        )
        checks["unavailable"] = denied(execute, g, s, src, dst, available=lambda: "1")
    return checks


def replace_pairs():
    results = []
    for pair, slot in itertools.product(PAIRS, (0, 1)):
        with fixture() as (g, s, src, dst):
            live = set(pair)
            approvals = []

            def approve(d):
                approvals.append(d)
                return True

            def watch(name, i, p):
                if name == "first_grant" and len(approvals) == 1:
                    live.clear()
                    live.update(set("123") - {pair[slot]})

            row = execute(
                g, s, src, dst, consent=approve, available=lambda: live, observe=watch
            )
            need(
                len(approvals) == 2
                and fingerprint(dst) == s.expected
                and row["replacements"] == 1
                and row["signers"] == 7
            )
            x, y = approvals
            need(x.pair == pair and y.pair == "".join(sorted(live)))
            need(
                x.file == y.file
                and x.index == y.index
                and x.nonce == y.nonce
                and x.page == y.page
            )
            need(
                all(
                    getattr(x, k) != getattr(y, k)
                    for k in ("lease", "domain", "digest", "statement")
                )
            )
            results.append(
                dict(
                    initial=pair,
                    lost=pair[slot],
                    replacement=y.pair,
                    consents=2,
                    roles=7,
                    fresh=True,
                    opened=row["openings"],
                    direct=row["unicast"],
                    control=row["control"],
                )
            )
    return results


class Interrupted(Exception):
    pass


def faults():
    rows = []
    for case in (
        "refusal",
        "renewal_refused",
        "no_alternative",
        "after_fence",
        "after_grants",
        "after_open",
        "page_denied",
        "source_changed",
        "bad_schedule",
        "time_limit",
        "wall_back",
        "collision",
        "before_claim",
        "left_prepared",
        "right_first",
        "right_granted",
        "left_opened",
        "right_publishing",
        "between_pages",
        "closed_store",
    ):
        with fixture(
            4102 if case in ("source_changed", "page_denied", "between_pages") else 17
        ) as (g, s, src, dst):
            log = []
            live = set("12")
            calls = []
            stop_ms = []

            def cancel(which):
                before = time.perf_counter_ns()
                need(g.stores[which].stop(s.token))
                stop_ms.append((time.perf_counter_ns() - before) / 1e6)

            def approve(ev):
                calls.append(ev.index)
                if case == "source_changed" and ev.index == 0:
                    with src.open("r+b") as f:
                        f.seek(4092)
                        f.write(b"Z")
                if case == "time_limit":
                    clock.return_value = s.expires
                if case == "wall_back":
                    clock.return_value = original - 1
                return not (
                    case == "refusal"
                    or case == "renewal_refused"
                    and len(calls) > 1
                    or case == "page_denied"
                    and ev.index == 1
                )

            def observe(phase, i, pair):
                log.append(phase)
                if (
                    phase == "first_grant"
                    and len(calls) == 1
                    and case in ("renewal_refused", "no_alternative")
                ):
                    live.clear()
                    live.update("23" if case == "renewal_refused" else "2")
                if (case, phase) in (
                    ("after_fence", "fenced"),
                    ("after_grants", "granted"),
                    ("after_open", "opened"),
                ):
                    raise Interrupted
                if (case, phase) in (
                    ("left_prepared", "prepared"),
                    ("left_opened", "opened"),
                ):
                    cancel(0)
                if (case, phase) in (
                    ("right_first", "first_grant"),
                    ("right_granted", "granted"),
                    ("right_publishing", "publishing"),
                ):
                    cancel(1)
                if case == "between_pages" and phase == "page" and i == 1:
                    cancel(0)
                if phase == "publishing" and case == "collision":
                    dst.write_bytes(b"other publisher")
                if case == "closed_store" and phase == "claimed":
                    g.stores[1].close()

            original = time.time()
            if case == "before_claim":
                cancel(0)
            if case == "bad_schedule":
                live.update("9")
            errors = (
                (Interrupted,)
                if case.startswith("after_")
                else (
                    (FileExistsError,)
                    if case == "collision"
                    else (
                        (sqlite3.ProgrammingError,)
                        if case == "closed_store"
                        else (Rejected,)
                    )
                )
            )
            with patch("qgf4.time", return_value=original) as clock:
                exc = denied(
                    execute,
                    g,
                    s,
                    src,
                    dst,
                    available=lambda: live,
                    consent=approve,
                    observe=observe,
                    errors=errors,
                )
            expected = {
                "refusal": ([0], 0),
                "renewal_refused": ([0, 0], 0),
                "no_alternative": ([0], 0),
                "after_fence": ([0], 0),
                "after_grants": ([0], 0),
                "after_open": ([0], 1),
                "page_denied": ([0, 1], 1),
                "source_changed": ([0], 1),
                "bad_schedule": ([], 0),
                "time_limit": ([0], 0),
                "wall_back": ([0], 0),
                "collision": ([0], 1),
                "before_claim": ([], 0),
                "left_prepared": ([0], 0),
                "right_first": ([0], 0),
                "right_granted": ([0], 0),
                "left_opened": ([0], 1),
                "right_publishing": ([0], 1),
                "between_pages": ([0], 1),
                "closed_store": ([], 0),
            }
            need((calls, log.count("opened")) == expected[case])
            need(not list(src.parent.glob(".qg-stage-*")))
            if case == "collision":
                need(dst.read_bytes() == b"other publisher")
            else:
                need(not dst.exists())

            def never(e):
                raise AssertionError("Unexpected repeat")

            with ExitStack() as stack:
                again = open_stores(g.lab, src.parent, stack, s.audience)
                denied(execute, again, s, src, src.parent / "retry", consent=never)
            rows.append(
                dict(
                    case=case,
                    exception=exc,
                    callbacks=calls,
                    trace=log,
                    opened=log.count("opened"),
                    stop_ms=stop_ms,
                    replay_refused=True,
                    published=False,
                )
            )
            print(case, flush=True)
    return rows


def snapshots():
    results = {}
    for mask in ("none", "left", "right", "both"):
        with fixture(live="12") as (g, s, src, dst), ExitStack() as stack:
            # sqlite backup only on synthetic in-memory fixtures. All files are private temporary files.
            saved = []
            for store in g.stores:
                db = stack.enter_context(closing(sqlite3.connect(":memory:")))
                store.db.backup(db)
                saved.append(db)
            execute(g, s, src, dst)
            need(fingerprint(dst) == s.expected)
            for db, store in zip(saved, g.stores):
                need(not store.stop(s.token))
                if mask in (store.side, "both"):
                    db.backup(store.db)
            calls = []

            def approve(d):
                calls.append(d.index)
                return True

            with ExitStack() as reopened:
                h = open_stores(g.lab, src.parent, reopened, s.audience)
                target = src.parent / "again"
                if mask == "both":
                    execute(h, s, src, target, consent=approve)
                    need(calls == [0] and fingerprint(target) == s.expected)
                else:
                    denied(execute, h, s, src, target, consent=approve)
                    need(not calls and not target.exists())
            results[mask] = dict(callbacks=len(calls), second_output=target.exists())
    with fixture() as (g, s, src, dst), closing(sqlite3.connect(":memory:")) as saved:
        single = g.stores[0]
        single.db.backup(saved)
        single.claim(s, rand(32))
        denied(single.claim, s, rand(32))
        saved.backup(single.db)
        single.claim(s, rand(32))
        results["one_store_claim_after_restore"] = True
    return results


def concurrency():
    with fixture() as (g, s, src, dst):
        sync = Barrier(6)
        anchor = authority(g.lab)

        def run(_):
            with ExitStack() as stack:
                a = [
                    stack.enter_context(closing(Store(t.path, anchor, t.side)))
                    for t in g.stores
                ]
                owner = rand(32)
                sync.wait(15)
                try:
                    for v in a:
                        v.claim(s, owner)
                    return 1
                except Rejected:
                    return 0

        with ThreadPoolExecutor(6) as pool:
            wins = sum(pool.map(run, range(6)))
        need(wins == 1)
    with fixture() as (g, s, src, dst):
        g.stores[0].claim(s, rand(32))
        denied(execute, g, s, src, dst)
        denied(execute, g, replace(s, expected=bytes(48)), src, dst)
        need(not dst.exists())
    return dict(writers=6, winners=wins, partial_claim_refused=True)


if __name__ == "__main__":
    out = {}
    for f in (validation, concurrency, snapshots, replace_pairs, faults):
        out[f.__name__] = f()
        print("PASS", f.__name__, flush=True)
    with open(sys.argv[1], "x") as f:
        json.dump(out, f, indent=2)
