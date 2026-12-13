"""Cross-language public host-context fixture. Deliberately public synthetic values. MIT."""

from pathlib import Path
import json, sys, hashlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from qgf4 import Intent, context, page_request, binding, Stream, need


def generate():
    data = bytes(i % 251 for i in range(4117))
    s = Intent(
        bytes(range(32)),
        bytes(range(32, 64)),
        hashlib.sha384(data).digest(),
        len(data),
        2100000000,
        ("12", "23"),
    )
    run = bytes(range(64, 96))
    sid = context(s, run)
    stream = Stream(sid, s.count)
    out = []
    for i in range(s.count):
        nonce = stream.start()
        p = page_request(s, nonce, i, data[i * 4092 : (i + 1) * 4092])
        lease = bytes([0xA0 + i]) * 32
        proof = bytes([0xB0 + i]) * 32
        stream.commit(nonce, proof)
        out.append(
            dict(
                nonce=nonce.hex(),
                token=p.token.hex(),
                content=p.content.hex(),
                page=p.digest.hex(),
                binding=binding(p, nonce, lease).hex(),
                after=stream.previous.hex(),
            )
        )
    return dict(
        file=s.digest.hex(), stream_id=sid.hex(), pages=out, final=stream.finish().hex()
    )


if __name__ == "__main__":
    path = ROOT / "vectors/context.json"
    if sys.argv[1:] == ["--write"]:
        with path.open("x") as f:
            json.dump(generate(), f, indent=2)
    need(generate() == json.loads(path.read_bytes()))
    print("PASS Python QGF4 context")
