"""Exercise inclusive cutoffs, re-enrollment and terminal epochs. MIT. Francisco Angulo de Lafuente."""

import json
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "quorum"))
from directory import message
from quorum import Identity, ROLES, need, roster
from gate import Gate, retirement
from revocation import refused


def keys():
    return {r: [Identity.generate().public, Identity.generate().public] for r in ROLES}


def test(work):
    db = work / "original.db"
    issuer = Identity.generate()
    pins = keys()
    stop = 2**32 - 1
    expiry = int(time.time()) + 60

    def enrollment(who, group, e):
        return e, group, expiry, who._sign(message(e, group, expiry))

    gate = Gate(db, issuer.public, provision=True)
    gate.install(*enrollment(issuer, pins, 1))
    gate.retire(1, issuer._sign(retirement(1)))
    need(not gate(roster(1, pins)))
    gate.install(*enrollment(issuer, pins, 2))
    need(gate(roster(2, pins)) and not gate(roster(1, pins)))
    gate.retire(stop, issuer._sign(retirement(stop)))
    need(not gate(roster(2, pins)))
    gate.close()
    gate = Gate(db, issuer.public)
    need(gate.floor == stop and not gate(roster(2, pins)))
    refused(gate.install, *enrollment(issuer, pins, stop))
    refused(gate.install, *enrollment(issuer, pins, 1))
    refused(roster, stop + 1, pins)
    refused(retirement, stop + 1)
    gate.close()

    # Simulate the outcome of an independent trusted bootstrap in a different namespace.
    replacement = Identity.generate()
    fresh = keys()
    new_gate = Gate(work / "different.db", replacement.public, provision=True)
    refused(new_gate.install, *enrollment(issuer, pins, 1))
    new_gate.install(*enrollment(replacement, fresh, 1))
    need(new_gate(roster(1, fresh)) and not new_gate(roster(1, pins)))
    refused(new_gate.retire, stop, issuer._sign(retirement(stop)))
    need(new_gate(roster(1, fresh)))
    new_gate.close()
    original = Gate(db, issuer.public)
    need(original.floor == stop and not original(roster(1, pins)))
    original.close()
    return dict(
        terminal_floor=stop,
        wraparound_accepted=False,
        same_key_in_newer_signed_roster_accepted=True,
        distinct_domain_rejected_old_issuer=True,
        original_floor_preserved=True,
    )


if __name__ == "__main__":
    target = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        result = test(Path(tmp))
    with target.open("x") as f:
        json.dump(result, f, indent=2)
    print("PASS re-enrollment, terminal epoch and distinct authority fixture")
