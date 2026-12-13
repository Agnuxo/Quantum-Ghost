"""Every sole active witness against every selected pair, plus a fixed strict intent. MIT."""

from contextlib import ExitStack
from pathlib import Path
from hashlib import sha256
import sys, tempfile, json

engine = sys.argv[1]
if engine not in ("performance", "selected"):
    raise ValueError("Invalid engine")
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / engine))
from enrolled import Lab, Operation
from parties import H, need, Rejected


def trial(pair, live):
    legacy = engine == "performance"
    calls = []
    with tempfile.TemporaryDirectory() as t, ExitStack() as stack:
        lab = Lab(Path(t), stack, **({} if legacy else dict(available=live)))

        def consent(*args):
            calls.append(1)
            return True

        stage = "enrollment"
        try:
            if legacy:
                op = Operation(lab, stack)
                for member in "123":
                    if member != live:
                        op.roles[member].abort()
                stage = "preparation"
                op.prepare(pair, data=b"synthetic", consent=consent)
            else:
                op = Operation(lab, stack, seats=pair, intent=bytes(32))
                stage = "preparation"
                op.prepare(data=b"synthetic", consent=consent)
            raise AssertionError("Reached prepared state with a single witness")
        except Rejected:
            need(stage == ("preparation" if legacy else "enrollment") and not calls)
            return dict(pair=pair, live=live, denied_at=stage, callbacks=len(calls))


def vector():
    nonce = bytes(range(32))
    expected = sha256(b"QG22/stream" + nonce).digest()
    with tempfile.TemporaryDirectory() as t, ExitStack() as stack:
        lab = Lab(Path(t), stack, available="13")
        op = Operation(lab, stack, nonce, seats="13", intent=H(b"QG22/stream", nonce))
        i = len(b"QG22/roster") + 4 + 8 + 32 + 32 + 2
        need(op.e.intent == expected == op.e.message[i : i + 32])
        return dict(nonce=nonce.hex(), intent=expected.hex())


if __name__ == "__main__":
    data = dict(
        engine=engine,
        rows=[trial(pair, w) for w in "123" for pair in ("12", "13", "23")],
    )
    if engine == "selected":
        data["vector"] = vector()
    with open(sys.argv[2], "x") as f:
        json.dump(data, f, indent=2)
    print("PASS", engine, len(data["rows"]), data.get("vector"))
