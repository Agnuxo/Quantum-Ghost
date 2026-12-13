"""Matched logical witness outage matrix. MIT. Synthetic lab only."""

from pathlib import Path
import tempfile, sys, json
from contextlib import ExitStack

root = Path(__file__).resolve().parents[1]
profile = sys.argv[1]
if profile not in ("performance", "selected"):
    raise ValueError("profile")
sys.path.insert(0, str(root / profile))
from enrolled import Lab, Operation
from parties import need, Rejected, rand

legacy = profile == "performance"
rows = []
for pair in ("12", "13", "23"):
    (omitted,) = set("123") - set(pair)
    for condition in (
        "live",
        "absent_initial",
        "absent_late",
        "selected_lost",
        "only_one",
    ):
        present = (
            pair
            if condition == "absent_initial"
            else pair[:1] if condition == "only_one" else "123"
        )
        with tempfile.TemporaryDirectory() as t, ExitStack() as stack:
            lab = Lab(Path(t), stack, **({} if legacy else {"available": present}))
            payload = rand(63)
            delivered = False
            op = None
            enrollment = ""
            stopped_before = []
            stopped_after = []
            detached = []
            prepared = False
            try:
                if legacy:
                    op = Operation(lab, stack)
                    enrollment = "".join(sorted(op.roles))
                    for w in sorted(set("123") - set(present)):
                        stopped_before.append(w)
                        op.roles[w].abort()
                    op.prepare(pair, data=payload, consent=lambda *a: True)
                else:
                    op = Operation(lab, stack, seats=pair, intent=rand(32))
                    enrollment = "".join(sorted(op.address.values()))
                    op.prepare(data=payload, consent=lambda *a: True)
                    need(set(op.address.values()) == set("AB" + pair))
                prepared = True
                if condition == "absent_late":
                    if legacy:
                        op.roles[omitted].abort()
                        stopped_after.append(omitted)
                    else:
                        # The omitted role was never an enrolled party. Remove only
                        # its idle journal and its entry in the local availability set.
                        need(omitted not in op.address.values())
                        lab.available = lab.available - {omitted}
                        lab.db.pop(omitted).close()
                        detached.append(omitted)
                if condition == "selected_lost":
                    op.roles[pair[0] if legacy else "1"].abort()
                    stopped_after.append(pair[0])
                obs = op.deliver()
                delivered = True
            except Rejected:
                need(not hasattr(op, "result"))
            if delivered:
                need(op.result == payload and obs["consent_count"] == 4)
            expected = condition in ("live", "absent_late") or (
                condition == "absent_initial" and not legacy
            )
            need(delivered == expected)
            rows.append(
                dict(
                    pair=pair,
                    case=condition,
                    delivered=delivered,
                    journals="".join(sorted(lab.db)),
                    initial_journals="".join(sorted(lab.paths)),
                    enrolled=enrollment,
                    prepared=prepared,
                    stopped_before=stopped_before,
                    stopped_after=stopped_after,
                    detached=detached,
                )
            )
with open(sys.argv[2], "x") as f:
    json.dump(rows, f, indent=2)
print("PASS", profile, len(rows), flush=True)
