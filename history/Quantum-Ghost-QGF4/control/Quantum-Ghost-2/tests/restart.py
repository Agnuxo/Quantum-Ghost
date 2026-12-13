"""Cross-call retry regression. Only disposable data and a trusted local SQLite ledger. MIT."""

import sys, tempfile, json
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "selected"))
from gate import Request, Coordinator, Ledger, PAIRS
from parties import H, need, Rejected, rand
from enrolled import Lab


def run(folder, stack):
    lab = Lab(folder, stack)
    anchor = H(b"QG22/authority", lab.issuer.public, lab.operator.public)
    path = folder / "log.sqlite"
    body = b"disposable payload"
    rows = []
    for i, initial in enumerate(PAIRS):
        token = Request(rand(32), rand(32), H(body), PAIRS)
        first = Ledger(path, anchor, create=i == 0)
        first_lease = first.start(token, initial)
        first.advance(token, first_lease, "aborted")
        first.close()
        db = Ledger(path, anchor)
        stack.callback(db.close)
        coord = Coordinator(lab, db)
        choices = []
        approved = []

        def draw(eligible):
            choices.append(list(eligible))
            return initial if initial in eligible else eligible[0]

        def decide(d, seats, lease, *rest):
            need(lease != first_lease and d == token.digest)
            approved.append(seats)
            return True

        with patch("gate.choice", side_effect=draw):
            try:
                result = coord.deliver(token, body, decide, lambda: "123")
                need(result == body)
                delivered = True
            except Rejected:
                delivered = False
        rows.append(
            dict(
                aborted=initial,
                draws=choices,
                approved=approved,
                delivered=delivered,
                state=db.status(token),
            )
        )
        if delivered:
            try:
                coord.deliver(token, body, decide, lambda: "123")
                raise AssertionError("Unexpected token reuse")
            except Rejected:
                need(len(approved) == 1)
    return rows


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        rows = run(Path(tmp), stack)
        with open(sys.argv[1], "x") as f:
            json.dump(rows, f, indent=2)
        print("Successful restarts", sum(row["delivered"] for row in rows), flush=True)
        for row in rows:
            expected = [i for i in PAIRS if i != row["aborted"]]
            need(
                row["draws"] == [expected]
                and row["approved"] == expected[:1]
                and row["delivered"]
                and row["state"] == "finished"
            )
