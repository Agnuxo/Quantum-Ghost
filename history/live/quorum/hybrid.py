"""Quantum Ghost Protocol hybrid research profile v2. Experimental reference. MIT.
Francisco Angulo de Lafuente · https://orcid.org/0009-0001-1634-7063

All methods operate on complete bytes frames. Transport and trust enrollment are external.
"""
from functools import wraps
from hashlib import sha256, sha384
import hmac
from secrets import token_bytes
from threading import Lock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"QGP2"
MAX_BYTES, LAST = 8188, 63


class ProtocolError(Exception):
    """The caller must abandon the connection on a protocol failure."""


def check(ok):
    if not ok:
        raise ProtocolError("QGP rejected")


def header(t):
    return MAGIC + bytes([t])


def h(x):
    return sha384(x).digest()


def d(x):
    return sha256(x).digest()


def word(x):
    return x.to_bytes(4, "big")


def expect(data, size, kind):
    check(type(data) is bytes and len(data) == size and data[:5] == header(kind))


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


class Identity:
    """A local signing credential. Keep the seed private and enroll public bytes separately."""
    def __init__(self, key):
        self._key = key
        self.public = key.public_key().public_bytes_raw()

    @classmethod
    def generate(cls):
        return cls(mldsa.MLDSA65PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed):
        check(type(seed) is bytes and len(seed) == 32)
        return cls(mldsa.MLDSA65PrivateKey.from_seed_bytes(seed))

    def _sign(self, message):
        return self._key.sign(message)


class Session:
    def __init__(self, role, identity, peer_public, context):
        check(role in ("I", "R") and isinstance(identity, Identity))
        check(type(context) is bytes and 1 <= len(context) <= 255)
        check(type(peer_public) is bytes and len(peer_public) == 1952)
        check(peer_public != identity.public)
        self._lock = Lock()
        self._identity = identity
        self._peer = mldsa.MLDSA65PublicKey.from_public_bytes(peer_public)
        self._phase = "init" if role == "I" else "listen"
        self._tx = 16 if role == "I" else 17
        pk_i, pk_r = (identity.public, peer_public) if role == "I" else (peer_public, identity.public)
        self._binding = d(context) + d(pk_i) + d(pk_r)
        self._sent = self._received = 0
        self._local_final = self._remote_final = False
        self._keys = {}

    @property
    def state(self):
        return self._phase

    def _forget(self, phase):
        self._keys.clear()
        self._handshake_prefix = self._dh = self._binding_id = None
        self._ephemeral = self._one = self._three = self._transcript = None
        self._phase = phase

    def abort(self):
        if not self._lock.acquire(False):
            raise ProtocolError("QGP operation already in progress")
        try:
            self._forget("failed")
        finally:
            self._lock.release()

    def _derive(self, secret, two):
        self._transcript = h(b"QGP2/transcript" + self._one + two)
        self._handshake_prefix = self._one + two
        self._one = None
        for label in (b"finish/I", b"finish/R", b"record/I", b"record/R"):
            self._keys[label] = HKDF(algorithm=hashes.SHA384(), length=32,
                                     salt=self._transcript, info=b"QGP2/"+label).derive(secret)

    def _finish_frame(self, kind, prev=b""):
        label = b"finish/I" if kind == 3 else b"finish/R"
        prefix = header(kind) + self._transcript
        return prefix + hmac.digest(self._keys.pop(label), prefix + prev, "sha384")

    @step("init")
    def start(self):
        self._ephemeral = mlkem.MLKEM768PrivateKey.generate()
        self._dh = x25519.X25519PrivateKey.generate()
        ek = self._ephemeral.public_key().public_bytes_raw() + self._dh.public_key().public_bytes_raw()
        unsigned = header(1) + self._binding + token_bytes(32) + ek
        self._one = unsigned + self._identity._sign(unsigned)
        self._phase = "wait2"
        return self._one

    @step("listen")
    def reply(self, one):
        expect(one, 4658, 1)
        check(one[5:101] == self._binding)
        self._peer.verify(one[1349:], one[:1349])
        ek = mlkem.MLKEM768PublicKey.from_public_bytes(one[133:1317])
        secret, ciphertext = ek.encapsulate()
        private = x25519.X25519PrivateKey.generate()
        secret += private.exchange(x25519.X25519PublicKey.from_public_bytes(one[1317:1349]))
        ciphertext += private.public_key().public_bytes_raw()
        unsigned = header(2) + h(one) + token_bytes(32) + ciphertext
        two = unsigned + self._identity._sign(unsigned)
        self._one = one
        self._derive(secret, two)
        self._phase = "wait3"
        return two

    @step("wait2")
    def confirm(self, two):
        expect(two, 4514, 2)
        check(two[5:53] == h(self._one))
        self._peer.verify(two[1205:], two[:1205])
        secret = self._ephemeral.decapsulate(two[85:1173])
        secret += self._dh.exchange(x25519.X25519PublicKey.from_public_bytes(two[1173:1205]))
        self._ephemeral = self._dh = None
        self._derive(secret, two)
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

    def _bind(self, three, four):
        self._binding_id = d(b"QGP2/channel" + self._handshake_prefix + three + four)
        self._handshake_prefix = None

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
        self._keys[label] = hmac.digest(current, b"QGP2/next", "sha384")[:32]
        return AESGCM(hmac.digest(current, b"QGP2/key", "sha384")[:32])

    @step("open")
    def seal(self, plaintext, final=False):
        check(not self._local_final and type(plaintext) is bytes and type(final) is bool)
        index = self._sent
        check(len(plaintext) <= MAX_BYTES and (index < LAST or index == LAST and final))
        plaintext = word(len(plaintext)) + plaintext + bytes(MAX_BYTES-len(plaintext))
        prefix = header(self._tx) + self._transcript + bytes([final]) + word(index) + word(len(plaintext))
        data = self._cipher(self._tx).encrypt(bytes(8) + word(index), plaintext, prefix)
        self._advance(True, final)
        return prefix + data

    @step("open")
    def open(self, record):
        check(not self._remote_final and type(record) is bytes and len(record) == 8270)
        rx = self._tx ^ 1
        check(record[:53] == header(rx) + self._transcript and record[53] in (0, 1))
        final = record[53] == 1
        index = self._received
        check(record[54:58] == word(index) and record[58:62] == word(len(record)-78))
        check(index < LAST or index == LAST and final)
        plaintext = self._cipher(rx).decrypt(bytes(8) + word(index), record[62:], record[:62])
        length = int.from_bytes(plaintext[:4], "big")
        check(length <= MAX_BYTES and not any(plaintext[4+length:]))
        self._advance(False, final)
        return plaintext[4:4+length], final

    @step("closed")
    def eof(self):
        """Transport completion is valid only after the two authenticated FINAL records."""
        return True

