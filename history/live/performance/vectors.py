"""Cross-language public vector for QGF2 attachments. Synthetic material only.
MIT. Francisco Angulo de Lafuente.
"""

from pathlib import Path
import sys, json
from parties import Party, ROLES, Identity, need, H, rand
from suite import authenticate, verify, location


def create():
    keys = {r: Identity.generate() for r in ROLES}
    pins = {r: (keys[r].public, Identity.generate().public) for r in ROLES}
    tx = rand(32)
    a = Party("A", keys["A"], pins, 1, tx, lambda _: True)
    frames, cert = a.batch(1)
    # This independent public test publishes a temporary wrap key, never a signing key.
    test = Identity.generate()
    a.ctx, a.q, a.digest = rand(32), rand(32), rand(32)
    m = b"QGF2/voteA" + rand(32)
    ref = a._detach(test._sign(m))
    return dict(
        pk=keys["A"].public,
        cert=cert,
        **frames,
        ctx=a.ctx,
        q=a.q,
        digest=a.digest,
        approval=test.public,
        msg=m,
        ref=ref,
        blob=a.attachment
    )


def run(f):
    for k in ("AB", "A1", "A2", "A3"):
        authenticate(f["pk"], k, 1, f[k], f["cert"])

    class Test:
        _aad = Party._aad
        ctx = f["ctx"]
        q = f["q"]
        digest = f["digest"]

    sig = Party._resolve(Test(), "A", f["ref"], f["blob"])
    verify(f["approval"], sig, f["msg"])


if __name__ == "__main__":
    path = Path(__file__).with_name("vectors.json")
    if sys.argv[1:] == ["--new"]:
        a = create()
        with path.open("x") as f:
            json.dump({k: v.hex() for k, v in a.items()}, f, indent=2)
    run({k: bytes.fromhex(v) for k, v in json.loads(path.read_bytes()).items()})
    print("PASS Python attachment vector")
