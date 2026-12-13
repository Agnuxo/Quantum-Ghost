"""QGF2.1 strict ordered transfer. One QGF2 release for every original page.
Francisco Angulo de Lafuente. MIT. Private local input and output directories only.
"""

import tempfile, hmac, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets
from contextlib import ExitStack
from hashlib import sha384
from pathlib import Path
from time import perf_counter
from files import require, stage
from enrolled import Operation
from policy import Stream
from suite import MAGIC


def transfer(lab, source, target, consent, expected, *, selected=None, progress=None):
    """The trusted host pins a SHA-384 intent independently of transport."""
    require(type(expected) is bytes and len(expected) == 48)
    require(callable(consent))
    size = Path(source).stat().st_size
    count = (size + 4091) // 4092
    require(0 < count < 2**32)
    require((MAGIC, selected is not None) in ((b"QGF2", False), (b"QG22", True)))
    sid = sha384(
        b"QGF2.1/intent"
        + MAGIC
        + secrets.token_bytes(32)
        + expected
        + size.to_bytes(8, "big")
    ).digest()[:32]
    a, b = Stream(sid, count), Stream(sid, count)
    sums = dict(generated=0, routed=0, unicast=0, enrollment=0, permit=0)
    h = sha384()
    start = perf_counter()
    # Pin every page before the first approval without retaining the file in RAM.
    # Trusted local scratch space holds keyed fingerprints and authenticated ciphertext.
    check_key = secrets.token_bytes(32)
    scratch = AESGCM(secrets.token_bytes(32))
    with open(
        source, "rb", buffering=0
    ) as inp, tempfile.TemporaryFile() as tags, tempfile.TemporaryFile() as waiting:
        original = sha384()
        for index in range(count):
            data = inp.read(4092)
            require(len(data) == min(4092, size - 4092 * index))
            original.update(data)
            require(
                tags.write(
                    hmac.digest(check_key, index.to_bytes(4, "big") + data, "sha384")
                )
                == 48
            )
        require(not inp.read(1) and original.digest() == expected)
        tags.seek(0)
        inp.seek(0)
        require(not os.path.lexists(target))
        for index in range(count):
            data = inp.read(4092)
            require(len(data) == min(4092, size - 4092 * index))
            require(
                hmac.compare_digest(
                    tags.read(48),
                    hmac.digest(check_key, index.to_bytes(4, "big") + data, "sha384"),
                )
            )
            nonce = a.start()
            require(nonce == b.start())
            with ExitStack() as stack:

                def decision(d, z, n):
                    require(n == nonce)
                    return consent(index, count, expected, d, z, n) is True

                if selected is None:
                    op = Operation(lab, stack, nonce)
                    op.prepare(
                        secrets.choice(("12", "13", "23")), data=data, consent=decision
                    )
                else:
                    op = selected(lab, stack, nonce)
                    op.prepare(data=data, consent=decision)
                obs = op.deliver()
                require(op.result == data)
                require(obs["consent_count"] == 4)
                for k in ("generated", "routed", "unicast"):
                    sums[k] += obs[k]
                sums["enrollment"] += len(op.e.message) + len(op.sig)
                from policy import permit

                sums["permit"] += len(op.permit) + len(
                    permit(op.e.domain, op.roles["B"].tx, op.z, op.limit)
                )
                a.commit(nonce, op.roles["A"].final)
                b.commit(nonce, op.roles["B"].final)
                h.update(op.result)
                block = scratch.encrypt(index.to_bytes(12, "big"), op.result, sid)
                require(waiting.write(block) == len(block))
            if progress:
                progress(index + 1, count)
        require(not inp.read(1) and a.finish() == b.finish() and h.digest() == expected)
        waiting.seek(0)
        with stage(target) as out:
            final = sha384()
            for index in range(count):
                n = min(4092, size - 4092 * index)
                clear = scratch.decrypt(
                    index.to_bytes(12, "big"), waiting.read(n + 16), sid
                )
                require(len(clear) == n and out.write(clear) == n)
                final.update(clear)
            require(not waiting.read(1) and final.digest() == expected)
    return dict(
        pages=count,
        size=size,
        seconds=perf_counter() - start,
        sha384=h.hexdigest(),
        **sums
    )
