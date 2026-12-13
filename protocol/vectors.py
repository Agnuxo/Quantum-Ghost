"""Public test vector plus live cross-language handoffs. MIT."""

import sys, subprocess, json
from pathlib import Path
from hashlib import sha384
import chunks
from laboratory import sample, need, write
from exercise import Lab


def js(op, *fields, fail=False):
    p = subprocess.run(
        ["node", "chunks.mjs"],
        input=json.dumps([op, *[v.hex() for v in fields]]).encode(),
        capture_output=True,
        timeout=60,
    )
    if fail:
        need(p.returncode != 0 and b"Object refused" in p.stderr)
    else:
        need(p.returncode == 0)
        if op == "open":
            return p.stdout.decode()
        return tuple(bytes.fromhex(x) for x in json.loads(p.stdout))


def vector():
    data = sample(4093)
    seed = bytes(range(64))
    items = iter([seed[:32], seed[32:]])
    cap, wire = chunks.seal(data, randomness=lambda n: next(items))
    need(js("vector", data, seed) == (cap, wire))
    need(js("open", cap, wire) == sha384(data).hexdigest())
    js("open", cap, wire[:-1] + bytes([wire[-1] ^ 1]), fail=True)
    return dict(
        test_only=True,
        random_tape=seed.hex(),
        source=data.hex(),
        capsule=cap.hex(),
        wire=wire.hex(),
        keys=[chunks.key(seed[:32], wire[:40], i).hex() for i in range(2)],
        sha384=sha384(data).hexdigest(),
    )


def run(path):
    v = vector()
    need(v == json.loads(Path("object-vector.json").read_bytes()))
    lab = Lab()
    rows = []
    try:
        for n in (32, 1048576):
            data = sample(n)
            for javascript in ("A1", "B2"):
                cap, wire = js("seal", data) if "A" in javascript else chunks.seal(data)
                lab.trial(javascript, "12", len(cap), chunk=cap)
                need(lab.result == cap)
                digest = (
                    js("open", lab.result, wire)
                    if "B" in javascript
                    else sha384(chunks.recover(lab.result, wire)).hexdigest()
                )
                need(digest == sha384(data).hexdigest())
                rows.append(
                    dict(js_roles=javascript, size=n, wire=len(wire), sha384=digest)
                )
    finally:
        lab.close()
    write(path, dict(live=rows, public_vector=True, alteration_denied=True))
    print("PASS 4 complete mixed object data paths")


if __name__ == "__main__":
    run(sys.argv[1])
