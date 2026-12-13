"""Bidirectional synthetic QGL1 detached object fixtures. Francisco Angulo de Lafuente. MIT."""
import json
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))
from detached import CAPSULE_SIZE, LIMIT, InvalidObject, pack, unpack
from example import ROUTE, setup, open_pairs, exchange


def check(ok, label):
    if not ok:
        raise ValueError(label)


def node(action, n=0, wire=b""):
    result = subprocess.run(
        ["node", str(ROOT / "tests/detached.mjs"), action, str(n)],
        input=wire, stdout=subprocess.PIPE, check=True, timeout=90)
    return result.stdout


def approve_fixture(capsule):
    """Script all three local decisions for the synthetic test only."""
    nodes = setup(capsule)
    try:
        open_pairs(nodes)
        for i in range(1, 12):
            if i in (6, 8, 9):
                actor = nodes[ROUTE[i][0]]
                actor.approve(actor.review())
            exchange(nodes, i)
        delivered = nodes["B"].take()
        check(delivered == capsule and len(delivered) == CAPSULE_SIZE, "Capsule release")
        return delivered
    finally:
        for actor in nodes.values():
            actor.abort()


def fixture(n):
    return (bytes(range(256)) * ((n + 255) // 256))[:n]


def flipped(b, i):
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]


def negative():
    c, b = pack(fixture(257))
    other_c, other_b = pack(fixture(257))
    check(other_c != c and other_b != b, "Reused fixture")
    tag, length, magic = flipped(b, len(b) - 1), flipped(b, 19), flipped(b, 0)
    def rehash(blob):
        return c[:4] + sha256(blob).digest() + c[36:]
    cases = [
        ("empty", lambda: pack(b"")),
        ("oversize", lambda: pack(bytes(LIMIT + 1))),
        ("short capsule", lambda: unpack(c[1:], b)),
        ("bad capsule magic", lambda: unpack(flipped(c, 0), b)),
        ("wrong key", lambda: unpack(flipped(c, 67), b)),
        ("wrong digest", lambda: unpack(flipped(c, 4), b)),
        ("swapped object", lambda: unpack(c, other_b)),
        ("corrupt ciphertext", lambda: unpack(c, flipped(b, 20))),
        ("truncated blob", lambda: unpack(c, b[:-1])),
        ("bad blob magic", lambda: unpack(rehash(magic), magic)),
        ("false length", lambda: unpack(rehash(length), length)),
        ("bad tag with recomputed digest", lambda: unpack(rehash(tag), tag)),
    ]
    failed_closed = []
    for label, attempt in cases:
        try:
            attempt()
        except InvalidObject:
            failed_closed.append(label)
        else:
            raise ValueError("Unexpected acceptance of " + label)
    return failed_closed


def exercise(n):
    plain = fixture(n)
    capsule, blob = pack(plain)
    check(len(blob) == n + 36, "Blob length")
    check(node("open", n, approve_fixture(capsule) + blob) == b"PASS", "Node unpack")
    del capsule, blob
    wire = node("pack", n)
    check(len(wire) == CAPSULE_SIZE + n + 36, "Node fixture size")
    released = approve_fixture(wire[:CAPSULE_SIZE])
    check(unpack(released, wire[CAPSULE_SIZE:]) == plain, "Python unpack")
    return {"bytes": n, "sha256_plaintext": sha256(plain).hexdigest(),
            "python_to_node": "verified", "node_to_python": "verified"}


if __name__ == "__main__":
    failures = {"python": negative(), "node": json.loads(node("negative"))}
    check(failures["python"] == failures["node"] and len(failures["python"]) == 12, "Negative coverage")
    print(json.dumps({
        "scope": "Supplementary engineering check using local synthetic data and scripted Python QGL1 roles",
        "capsule_bytes": CAPSULE_SIZE,
        "round_trips": [exercise(n) for n in (1, 16001, 1048576, LIMIT)],
        "rejected": failures,
    }, indent=2))
