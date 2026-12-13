"""QGF2.1 file object experiment. One indivisible authorization, never a page downgrade.
Use trusted private directories. No public raw-key API or automatic retries.
Francisco Angulo de Lafuente · MIT
"""

from pathlib import Path
from hashlib import sha384, sha256
from secrets import token_bytes
from contextlib import ExitStack
from time import perf_counter
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from files import require, stage

PAGE = 4092
FRAME = PAGE + 16
HEADER = 44
DESC = HEADER + 8 + 32 + 48 + 48
PURPOSE = b"QG21"
SUITES = (b"QGF2", b"QG22")


def u32(i):
    require(type(i) is int and 0 <= i < 2**32)
    return i.to_bytes(4, "big")


def pages(size):
    require(type(size) is int and 1 <= size <= PAGE * (2**32 - 1))
    return (size + PAGE - 1) // PAGE


def cipher(master, head, i):
    ctx = head + u32(i)
    key = HKDF(
        algorithm=hashes.SHA384(), length=32, salt=head[8:40], info=b"QG21/page" + ctx
    ).derive(master)
    return AESGCM(key), bytes(8) + u32(i), ctx


def seal(source, transport, profile):
    """The returned descriptor is private and must be released as a QGF object."""
    require(profile in SUITES)
    size = Path(source).stat().st_size
    n = pages(size)
    head = PURPOSE + profile + token_bytes(32) + u32(n)
    master = token_bytes(32)
    clear, wire = sha384(), sha384(head)
    with open(source, "rb") as src, stage(transport) as dst:
        require(dst.write(head) == HEADER)
        for i in range(n):
            chunk = src.read(PAGE)
            require(len(chunk) == min(PAGE, size - i * PAGE))
            clear.update(chunk)
            box, nonce, aad = cipher(master, head, i)
            record = box.encrypt(nonce, chunk.ljust(PAGE, b"\x00"), aad)
            wire.update(record)
            require(dst.write(record) == FRAME)
        require(not src.read(1))
    return head + size.to_bytes(8, "big") + master + wire.digest() + clear.digest()


def authorized_shape(desc, profile):
    require(type(desc) is bytes and len(desc) == DESC)
    head = desc[:HEADER]
    require(profile in SUITES and head[:8] == PURPOSE + profile)
    size = int.from_bytes(desc[HEADER:52], "big")
    n = pages(size)
    require(head[-4:] == u32(n))
    return head, size, n


def restore(transport, target, desc, profile, expected):
    """Local receiving endpoint after complete release. The descriptor is a bearer secret."""
    head, size, n = authorized_shape(desc, profile)
    require(type(expected) is bytes and len(expected) == 48 and expected == desc[-48:])
    require(Path(transport).stat().st_size == HEADER + n * FRAME)
    key = desc[52:84]
    clear, wire = sha384(), sha384(head)
    with open(transport, "rb") as src, stage(target) as dst:
        require(src.read(HEADER) == head)
        for i in range(n):
            record = src.read(FRAME)
            require(len(record) == FRAME)
            wire.update(record)
            box, nonce, aad = cipher(key, head, i)
            plain = box.decrypt(nonce, record, aad)
            take = min(PAGE, size - i * PAGE)
            require(not any(plain[take:]))
            clear.update(plain[:take])
            require(dst.write(plain[:take]) == take)
        require(
            not src.read(1)
            and wire.digest() == desc[84:132]
            and clear.digest() == expected
        )


def resume(transport, partial, expected_size, expected_digest, *, limit=None):
    """Resume an interrupted ciphertext copy. Both locations must be private regular files.
    The trusted sender pins the serialized length and digest. No plaintext resume.
    """
    require(
        type(expected_size) is int
        and HEADER < expected_size <= HEADER + FRAME * (2**32 - 1)
    )
    require((expected_size - HEADER) % FRAME == 0)
    require(type(expected_digest) is bytes and len(expected_digest) == 48)
    require(limit is None or (type(limit) is int and limit > 0))
    path = Path(partial)
    require(not path.is_symlink() and Path(transport).stat().st_size == expected_size)
    with open(transport, "rb") as src, open(
        path, "r+b" if path.exists() else "x+b"
    ) as dst:
        require(not os.path.samefile(src.fileno(), dst.fileno()))
        digest = sha384()
        have = os.fstat(dst.fileno()).st_size
        require(have <= expected_size)
        left = have
        while left:
            block = dst.read(min(left, 65536))
            require(block and src.read(len(block)) == block)
            digest.update(block)
            left -= len(block)
        total = expected_size - have
        todo = total if limit is None else min(limit, total)
        cursor = 0
        while cursor < todo:
            block = src.read(min(todo - cursor, 65536))
            require(block and dst.write(block) == len(block))
            digest.update(block)
            cursor += len(block)
        dst.flush()
        os.fsync(dst.fileno())
        if todo < total:
            return False
        require(not src.read(1) and digest.digest() == expected_digest)
        return True


def send_file(lab, source, target, transport, *, consent, expected, unit, seats=None):
    """Trusted local lab only. Explicit object intent, no reuse of any prior descriptor."""
    from enrolled import Operation
    from suite import MAGIC
    from policy import permit

    require(unit == "one-indivisible-file" and callable(consent))
    require(
        (MAGIC == b"QGF2" and seats is None) or (MAGIC == b"QG22" and seats is not None)
    )
    start = perf_counter()
    desc = seal(source, transport, MAGIC)
    require(desc[-48:] == expected)
    request = sha256(b"QG21/object" + desc[:52] + desc[84:]).digest()
    nonce = sha256(b"QG21/session" + request + token_bytes(32)).digest()
    with ExitStack() as stack:

        def decide(d, z, n):
            require(n == nonce)
            return consent(unit, expected, seats, request, d, z, n) is True

        if MAGIC == b"QG22":
            op = Operation(lab, stack, nonce, seats=seats, intent=request)
            op.prepare(data=desc, consent=decide)
        else:
            from secrets import choice

            op = Operation(lab, stack, nonce)
            op.prepare(choice(("12", "13", "23")), data=desc, consent=decide)
        obs = op.deliver()
        require(obs["consent_count"] == 4 and op.result == desc)
        restore(transport, target, op.result, MAGIC, expected)
        stop = perf_counter()
        control = (
            len(op.sig)
            + len(op.e.message)
            + len(op.permit)
            + len(permit(op.e.domain, op.roles["B"].tx, op.z, op.limit))
        )
    raw = Path(transport).stat().st_size
    return dict(
        seconds=stop - start,
        profile=MAGIC.decode(),
        file_bytes=Path(target).stat().st_size,
        sha384=expected.hex(),
        ciphertext=raw,
        unicast=raw + obs["unicast"],
        shared=raw + obs["routed"],
        control=control,
        approvals=obs["consent_count"],
    )
