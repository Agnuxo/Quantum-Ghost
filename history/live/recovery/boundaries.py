"""Cross-language wire boundary and all-role replay controls. MIT. Francisco Angulo de Lafuente."""

import json, sys, tempfile
from pathlib import Path
from contextlib import ExitStack
from dual import H, ROLES, Enrollment, u32, need, Rejected
from quorum import Identity
from pipe_client import Process, Denied, command
from lab import Lab, Operation, refused


def check_limit(argv, d):
    with ExitStack() as stack:
        keeper = Process(argv)
        stack.callback(keeper.close)
        issuer, policy = Identity.generate(), Identity.generate()
        k = keeper.start("A", issuer.public, policy.public)
        keys = [Identity.generate().public for _ in range(15)]
        keys[10] = k
        # The independent encoding exercises the upper endpoint even when the constructor refuses it.
        encoded = (
            b"QGC1/roster"
            + u32(1)
            + d.to_bytes(8, "big")
            + H(issuer.public)
            + H(policy.public)
            + b"".join(keys)
        )
        try:
            e = Enrollment(issuer.public, policy.public, 1, d, tuple(keys))
            need(e.message == encoded)
            py = True
        except Rejected:
            py = False
        try:
            result = keeper.call("install", Enrollment=encoded, Signature=issuer._sign(encoded))
            need(result == H(encoded))
            go = True
        except Denied:
            go = False
        return dict(expiry=str(d), python=py, go=go)


def run(argv, tmp):
    limits = [check_limit(argv, d) for d in (2**62 - 1, 2**62, 2**62 + 1)]
    need([z["python"] for z in limits] == [True, False, False])
    need(all(z["python"] == z["go"] for z in limits))
    repeats = {r: 0 for r in ROLES}
    with ExitStack() as top:
        lab = Lab(tmp, argv, top)
        for pair in ("12", "13", "23"):
            with ExitStack() as stack:
                op = Operation(lab, stack)
                op.prepare(pair, 1)
                op.deliver()
                for r in "AB" + pair:
                    refused(Denied, op.services[r].approve, op.requests[r])
                    repeats[r] += 1
    need(list(repeats.values()) == [3, 3, 2, 2, 2])
    return dict(boundary=limits, identical_vote_requests_denied=repeats)


if __name__ == "__main__":
    output = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        report = run(command(sys.argv[1]), Path(tmp))
    with output.open("x") as f:
        json.dump(report, f, indent=2)
    print(report)
