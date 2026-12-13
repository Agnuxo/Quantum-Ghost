"""Trace only the order of object-key derivation in a disposable QG22 test. MIT."""

import sys, tempfile, json
from pathlib import Path
from unittest.mock import patch
from contextlib import ExitStack

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "selected"))
import parties
from parties import need, rand, Party
from enrolled import Lab, Operation


def sample(base, stack):
    lab = Lab(base, stack, available="13")
    op = Operation(lab, stack, seats="13", intent=rand(32))
    trace = []
    real_combine = parties.combine
    real_offer = Party.offer
    real_release = Party.release

    def mark(original):
        def run(role, *args, **kwargs):
            trace.append(role.role + " enter")
            result = original(role, *args, **kwargs)
            trace.append(role.role + " exit")
            return result

        return run

    def combine(label, *args):
        if label == b"object":
            need(len(args) == 3 and len(args[2]) == 32)
            trace.append("derive object key using G")
        return real_combine(label, *args)

    def consent(*args):
        trace.append("synthetic consent")
        return True

    payload = b"synthetic object"
    with patch.object(parties, "combine", combine), patch.object(
        Party, "offer", mark(real_offer)
    ), patch.object(Party, "release", mark(real_release)):
        op.prepare(data=payload, consent=consent)
        op.deliver()
    need(op.result == payload)
    need(
        trace
        == [
            "A enter",
            "derive object key using G",
            "A exit",
            "synthetic consent",
            "B enter",
            "derive object key using G",
            "B exit",
        ]
    )
    return dict(events=trace, payload_verified=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        result = sample(Path(tmp), stack)
        with open(sys.argv[1], "x") as f:
            json.dump(result, f, indent=2)
        print(result)
