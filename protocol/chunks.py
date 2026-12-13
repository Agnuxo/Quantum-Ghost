"""QGO1 object records. MIT. Francisco Angulo de Lafuente."""

import hashlib
from parties import exact, need, rand, u32, MAX
from suite import SUITE, derive, h, AESGCM

HEADER = 40
FRAME = 4112
CAPSULE = 120


def key(master, header, index):
    return derive(
        b"chunk/" + u32(index), h(SUITE, b"/payload", header), exact(master, 32)
    )


def seal(data, *, randomness=rand):
    need(type(data) is bytes and 0 < len(data) <= MAX * (2**32 - 1))
    count = (len(data) + MAX - 1) // MAX
    master = exact(randomness(32), 32)
    head = b"QGO1" + exact(randomness(32), 32) + u32(count)
    body = bytearray(head)
    for i in range(count):
        raw = data[i * MAX : (i + 1) * MAX]
        padded = u32(len(raw)) + raw + bytes(MAX - len(raw))
        body.extend(
            AESGCM(key(master, head, i)).encrypt(bytes(12), padded, head + u32(i))
        )
    wire = bytes(body)
    return master + head + h(SUITE, b"/ciphertext", wire), wire


def recover(capsule, wire, checkpoint=None):
    exact(capsule, CAPSULE)
    need(type(wire) is bytes and len(wire) >= HEADER and wire.startswith(b"QGO1"))
    head = wire[:HEADER]
    n = int.from_bytes(head[-4:], "big")
    need(n > 0 and len(wire) == HEADER + n * FRAME and capsule[32:72] == head)
    need(capsule[72:] == h(SUITE, b"/ciphertext", wire))
    output = bytearray()
    for i in range(n):
        pos = HEADER + i * FRAME
        raw = AESGCM(key(capsule[:32], head, i)).decrypt(
            bytes(12), wire[pos : pos + FRAME], head + u32(i)
        )
        m = int.from_bytes(raw[:4], "big")
        need(0 < m <= MAX and (m == MAX or i == n - 1) and not any(raw[m + 4 :]))
        output.extend(raw[4 : m + 4])
        if checkpoint is not None:
            checkpoint()
    return bytes(output)
