"""QGF2. MIT. Francisco Angulo de Lafuente · https://orcid.org/0009-0001-1634-7063
Experimental fixed suite. Each KEM tuple is ephemeral and single use.
"""

from hashlib import sha256, sha384
from secrets import token_bytes as rand
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pqcrypto.kem import hqc_192 as code
from pqcrypto.sign import slh_dsa_sha2_192f as slh
from functools import wraps
from threading import Lock
import hmac

PUB, CT, SIG = 5730, 10098, 38973
MAGIC = b"QGF2"
SUITE = b"QGF2/ML-KEM-768+HQC-192-pqcrypto1+X25519/ML-DSA-65+SLH-DSA-SHA2-192f/HKDF-SHA384/AES256GCM"
LABELS = (b"L", b"H", b"X")


def check(ok):
    if not ok:
        raise ValueError("QGF2 refused")


def exact(x, n):
    check(type(x) is bytes and len(x) == n)
    return x


def h(*xs):
    return sha384(b"".join(xs)).digest()


def d(x):
    return sha256(x).digest()


def word(x):
    return x.to_bytes(4, "big")


def header(t):
    return MAGIC + bytes([t])


def expect(frame, n, t):
    check(exact(frame, n)[:5] == header(t))


import os

backend_name = "pqcrypto"
sign_slh = slh.sign
if "QGF_LIBCRYPTO" in os.environ:
    from native import backend

    sign_slh, backend_name = backend(os.environ["QGF_LIBCRYPTO"])

PAIRS = ("AB", "A1", "A2", "A3", "B1", "B2", "B3")


def group(role, kind):
    check(kind in (1, 2))
    names = tuple(p for p in PAIRS if p[kind - 1] == role)
    check(bool(names))
    return names


def location(blob):
    return h(SUITE, b"/attachment", blob)


def statement(role, kind, leaves):
    return MAGIC + b"/vector" + role.encode() + bytes([kind]) + leaves


def certificate(identity, role, kind, drafts):
    names = group(role, kind)
    check(set(drafts) == set(names))
    leaves = b"".join(h(SUITE, b"/leaf", p.encode(), drafts[p]) for p in names)
    return leaves + identity._sign(statement(role, kind, leaves))


def authenticate(pk, pair, kind, frame, blob):
    role = pair[kind - 1]
    names = group(role, kind)
    expect(frame, (5863 if kind == 1 else 10183) + 48, kind)
    exact(blob, 48 * len(names) + SIG)
    check(location(blob) == frame[-48:])
    i = names.index(pair) * 48
    check(blob[i : i + 48] == h(SUITE, b"/leaf", pair.encode(), frame[:-48]))
    verify(pk, blob[-SIG:], statement(role, kind, blob[:-SIG]))


class Identity:
    def __init__(self, primary, second):
        self.primary = primary
        self.second = second[1]
        self.public = primary.public_key().public_bytes_raw() + second[0]

    @classmethod
    def generate(cls):
        return cls(mldsa.MLDSA65PrivateKey.generate(), slh.keygen())

    def _sign(self, msg):
        first = self.primary.sign(msg)
        return first + sign_slh(self.second, MAGIC + b"/second" + h(msg, first))

    def __getstate__(self):
        raise TypeError("private credential")


def verify(pk, sig, msg):
    exact(pk, 2000)
    exact(sig, SIG)
    mldsa.MLDSA65PublicKey.from_public_bytes(pk[:1952]).verify(sig[:3309], msg)
    check(
        slh.verify(pk[1952:], MAGIC + b"/second" + h(msg, sig[:3309]), sig[3309:])
        is None
    )


def generate():
    m = mlkem.MLKEM768PrivateKey.generate()
    p, c = code.keygen()
    x = x25519.X25519PrivateKey.generate()
    return exact(
        m.public_key().public_bytes_raw() + p + x.public_key().public_bytes_raw(), PUB
    ), (m, c, x)


def exchange(x, pk):
    return x.exchange(x25519.X25519PublicKey.from_public_bytes(pk))


def encaps(pk):
    exact(pk, PUB)
    s, m = mlkem.MLKEM768PublicKey.from_public_bytes(pk[:1184]).encapsulate()
    c, t = code.encaps(pk[1184:-32])
    x = x25519.X25519PrivateKey.generate()
    return exact(m + c + x.public_key().public_bytes_raw(), CT), (
        s,
        t,
        exchange(x, pk[-32:]),
    )


def decaps(priv, ct):
    exact(ct, CT)
    m, c, x = priv
    return (
        m.decapsulate(ct[:1088]),
        code.decaps(c, ct[1088:-32]),
        exchange(x, ct[-32:]),
    )


def derive(label, salt, ikm):
    return HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=exact(salt, 48),
        info=SUITE + b"/" + label,
    ).derive(ikm)


def combine(label, salt, secrets, ghost=None):
    check(len(secrets) == 3 and (label == b"object") == (ghost is not None))
    ikm = b"".join(k + exact(v, 32) for k, v in zip(LABELS, secrets))
    if ghost is not None:
        ikm += b"G" + exact(ghost, 32)
    return derive(label, salt, ikm)


def share(mode, role, secret, base, body, nonce=None):
    check(role in (b"A", b"B", b"1", b"2", b"3"))
    a = SUITE + b"/share/" + role
    box = AESGCM(derive(b"share/" + role, base, exact(secret, 32)))
    n = 32 if role in (b"A", b"B") else 64
    if mode == "seal":
        iv = rand(12) if nonce is None else exact(nonce, 12)
        return iv + box.encrypt(iv, exact(body, n), a + base)
    check(mode == "open")
    exact(body, n + 28)
    return box.decrypt(body[:12], body[12:], a + base)


def object_base(ctx, request, ct):
    return h(SUITE, b"/setup", exact(ctx, 32), exact(request, 5762), exact(ct, CT))


def object_salt(base, u, v, commits):
    return h(
        SUITE,
        b"/object",
        exact(base, 48),
        exact(u, 60),
        exact(v, 60),
        exact(commits, 96),
    )


class ProtocolError(Exception):
    pass


def step(phase):
    def decorate(fn):
        @wraps(fn)
        def wrapper(self, *args, **kwargs):
            if not self._lock.acquire(False):
                raise ProtocolError("QGP operation already in progress")
            try:
                check(self._phase == phase)
                return fn(self, *args, **kwargs)
            except Exception:
                self._forget("failed")
                raise ProtocolError("QGP rejected") from None
            finally:
                self._lock.release()

        return wrapper

    return decorate


class Session:
    def __init__(self, role, identity, peer_public, context):
        check(role in ("I", "R") and identity.public != peer_public)
        self._lock = Lock()
        self._identity = identity
        self._peer = exact(peer_public, 2000)
        self._phase = "init" if role == "I" else "listen"
        self._tx = 16 if role == "I" else 17
        a, b = (
            (identity.public, peer_public)
            if role == "I"
            else (peer_public, identity.public)
        )
        self.pair = context[4:6].decode("ascii")
        check(len(context) == 70 and self.pair in PAIRS and context[:4] == MAGIC)
        self._binding = d(SUITE + context) + d(a) + d(b)
        self._sent = self._received = 0
        self._local_final = self._remote_final = False
        self._keys = {}

    @property
    def state(self):
        return self._phase

    def _forget(self, phase):
        self._keys.clear()
        self._pending = self._priv = self._ss = self._one = self._two = self._three = (
            None
        )
        self._phase = phase

    def abort(self):
        with self._lock:
            self._forget("failed")

    def _derive(self, ss, two):
        self._two = two
        self._ss = ss
        self._transcript = h(SUITE, b"/transcript", self._one, two)
        for label in (b"finish/I", b"finish/R"):
            self._keys[label] = combine(label, self._transcript, ss)

    def _bind(self, three, four):
        end = self._one + self._two + three + four
        self._transcript = h(SUITE, b"/traffic", end)
        self._binding_id = d(MAGIC + b"/channel" + end)
        for label in (b"record/I", b"record/R"):
            self._keys[label] = combine(label, self._transcript, self._ss)
        self._ss = self._one = self._two = None

    def _finish_frame(self, kind, prev=b""):
        label = b"finish/I" if kind == 3 else b"finish/R"
        prefix = header(kind) + self._transcript
        return prefix + hmac.digest(self._keys.pop(label), prefix + prev, "sha384")

    @step("init")
    def offer_draft(self):
        ek, self._priv = generate()
        self._pending = header(1) + self._binding + rand(32) + ek
        self._phase = "draft1"
        return self._pending

    @step("draft1")
    def commit_one(self, ref):
        self._one = self._pending + exact(ref, 48)
        self._pending = None
        self._phase = "wait2"
        return self._one

    @step("listen")
    def reply_draft(self, one, cert):
        authenticate(self._peer, self.pair, 1, one, cert)
        check(one[5:101] == self._binding)
        self._one = one
        ct, self._ss = encaps(one[133:-48])
        self._pending = header(2) + h(one) + rand(32) + ct
        self._phase = "draft2"
        return self._pending

    @step("draft2")
    def commit_two(self, ref):
        two = self._pending + exact(ref, 48)
        self._pending = None
        self._derive(self._ss, two)
        self._phase = "wait3"
        return two

    @step("wait2")
    def confirm(self, two, cert):
        authenticate(self._peer, self.pair, 2, two, cert)
        check(two[5:53] == h(self._one))
        self._derive(decaps(self._priv, two[85:-48]), two)
        self._priv = None
        self._three = self._finish_frame(3)
        self._phase = "wait4"
        return self._three

    @step("wait3")
    def finish(self, three):
        expect(three, 101, 3)
        check(hmac.compare_digest(self._finish_frame(3), three))
        four = self._finish_frame(4, three)
        self._bind(three, four)
        self._phase = "open"
        return four

    @step("wait4")
    def accept(self, four):
        expect(four, 101, 4)
        check(hmac.compare_digest(self._finish_frame(4, self._three), four))
        self._bind(self._three, four)
        self._three = None
        self._phase = "open"

    @property
    def binding(self):
        check(self._phase == "open")
        return self._binding_id

    def __getstate__(self):
        raise TypeError("Live state cannot be exported")

    def _advance(self, tx, final):
        if tx:
            self._sent += 1
            self._local_final = final
        else:
            self._received += 1
            self._remote_final = final
        if self._local_final and self._remote_final:
            self._forget("closed")

    def _cipher(self, direction):
        label = b"record/I" if direction == 16 else b"record/R"
        current = self._keys.pop(label)
        self._keys[label] = hmac.digest(current, b"QGF2/next", "sha384")[:32]
        return AESGCM(hmac.digest(current, b"QGF2/key", "sha384")[:32])

    @step("open")
    def seal(self, plaintext, final=False):
        check(
            not self._local_final
            and type(plaintext) is bytes
            and type(final) is bool
            and len(plaintext) <= 40000
            and self._sent < 4
        )
        seq = word(self._sent)
        aad = (
            header(self._tx)
            + self._transcript
            + bytes([final])
            + seq
            + word(len(plaintext))
        )
        data = self._cipher(self._tx).encrypt(bytes(8) + seq, plaintext, aad)
        self._advance(True, final)
        return aad + data

    @step("open")
    def open(self, record):
        check(
            not self._remote_final
            and type(record) is bytes
            and 78 <= len(record) <= 40078
            and self._received < 4
        )
        rx = self._tx ^ 1
        check(record[:53] == header(rx) + self._transcript and record[53] in (0, 1))
        seq = word(self._received)
        check(record[54:62] == seq + word(len(record) - 78))
        data = self._cipher(rx).decrypt(bytes(8) + seq, record[62:], record[:62])
        last = bool(record[53])
        self._advance(False, last)
        return data, last
