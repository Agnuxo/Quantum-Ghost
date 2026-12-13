"""Two-slot outages, consent instrumentation and a crash after verified release.
Test-only hooks run locally on disposable payloads. MIT. Francisco Angulo de Lafuente.
"""

from pathlib import Path
from tempfile import TemporaryDirectory
from contextlib import ExitStack
from unittest.mock import patch
import sys, json, subprocess

root = Path(__file__).resolve().parents[1]


def trial(profile):
    sys.path.insert(0, str(root / profile))
    from parties import need, Rejected, H, rand, Party
    from enrolled import Lab, Operation

    original = profile == "performance"
    data = b"disposable payload"
    rows = []

    def consent(*args):
        seen.append(True)
        return True

    with TemporaryDirectory() as t, ExitStack() as top:
        p = Path(t)
        lab = Lab(p, top)
        for pair in ("12", "13", "23"):
            for lost in (0, 1, None):
                seen = []
                with ExitStack() as st:
                    if original:
                        op = Operation(lab, st)
                        op.prepare(pair, data=data, consent=consent)
                    else:
                        op = Operation(lab, st, seats=pair, intent=rand(32))
                        op.prepare(data=data, consent=consent)
                    need(len(seen) == 1)
                    if lost is not None:
                        role = pair[lost] if original else "12"[lost]
                        op.roles[role].abort()
                        try:
                            op.deliver()
                        except Rejected:
                            pass
                        else:
                            raise ValueError("Selected member missing")
                        need(not hasattr(op, "result"))
                    else:
                        op.deliver()
                        need(
                            op.result == data
                            and set(op.approved)
                            == set("AB" + (pair if original else "12"))
                            and len(op.approved) == 4
                        )
                    need(len(seen) == 1)
                    rows.append(
                        dict(
                            pair=pair,
                            offline=None if lost is None else pair[lost],
                            slot=lost,
                            callbacks=len(seen),
                            signing_roles=sorted(op.approved),
                            delivered=hasattr(op, "result"),
                        )
                    )
        out = dict(trials=rows)
        if not original:
            from gate import Ledger, Coordinator, Request, PAIRS

            path = p / "fault.sqlite"
            anchor = H(b"QG22/authority", lab.issuer.public, lab.operator.public)
            ledger = Ledger(path, anchor, create=True)
            coordinator = Coordinator(lab, ledger)
            req = Request(rand(32), rand(32), H(data), PAIRS)
            releases = []
            release = Party.release
            commit = ledger.advance

            def record(self, grants):
                plain = release(self, grants)
                need(plain == data)
                releases.append(H(plain))
                return plain

            def lose_confirmation(r, lease, new):
                if new == "finished":
                    need(releases == [H(data)] and ledger.status(r) == "fenced")
                    raise ConnectionError("lost after successful decryption")
                commit(r, lease, new)

            seen = []
            with patch.object(Party, "release", record), patch.object(
                ledger, "advance", lose_confirmation
            ):
                try:
                    coordinator.deliver(req, data, consent, lambda: "12")
                except ConnectionError:
                    pass
                else:
                    raise ValueError("missing fault")
            need(releases == [H(data)] and len(seen) == 1)
            ledger.close()
            restored = Ledger(path, anchor)
            top.callback(restored.close)
            need(restored.status(req) == "fenced")
            restarted = Coordinator(lab, restored)
            for pair in PAIRS:
                try:
                    restarted.deliver(req, data, consent, lambda: pair)
                except Rejected:
                    pass
                else:
                    raise ValueError("duplicate")
            need(len(seen) == 1 and restored.status(req) == "fenced")
            out["after_decrypt"] = dict(
                verified_openings=len(releases),
                state=restored.status(req),
                replays_denied=3,
                callbacks=len(seen),
            )
    return out


if __name__ == "__main__":
    if sys.argv[1] == "sample":
        print(json.dumps(trial(sys.argv[2])))
    else:
        results = {
            profile: json.loads(
                subprocess.check_output(
                    [sys.executable, "-B", __file__, "sample", profile], timeout=300
                )
            )
            for profile in ("performance", "selected")
        }
        with open(sys.argv[1], "x") as f:
            json.dump(results, f, indent=2)
        print("PASS both slots, one consent per release, post-decryption loss")
