"""Optional QGL1 detached object profile. Francisco Angulo de Lafuente, 2026. MIT.

The capsule contains the key. Send it only as protected input to a fresh QGL1
operation. Only the blob belongs on untrusted storage. In-memory research API.
"""
from hashlib import sha256
from hmac import compare_digest
from secrets import token_bytes
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LIMIT = 64 * 1024 * 1024
CAPSULE_SIZE = 68


class InvalidObject(ValueError):
    def __init__(self):
        super().__init__("Detached object rejected")


def _check(condition: bool) -> None:
    if not condition:
        raise InvalidObject()


def pack(data: bytes) -> tuple[bytes, bytes]:
    """Return (secret capsule, publishable encrypted blob). Use a new pair each time."""
    _check(isinstance(data, bytes) and 1 <= len(data) <= LIMIT)
    key, nonce = token_bytes(32), token_bytes(12)
    header = b"QGB1" + nonce + len(data).to_bytes(4, "big")
    blob = header + AESGCM(key).encrypt(nonce, data, header)
    return b"QGK1" + sha256(blob).digest() + key, blob


def unpack(capsule: bytes, blob: bytes) -> bytes:
    """Return only authenticated object bytes, after accepting an approved capsule."""
    _check(isinstance(capsule, bytes) and len(capsule) == CAPSULE_SIZE)
    _check(isinstance(blob, bytes) and 37 <= len(blob) <= LIMIT + 36)
    _check(capsule[:4] == b"QGK1" and blob[:4] == b"QGB1")
    _check(int.from_bytes(blob[16:20], "big") == len(blob) - 36)
    _check(compare_digest(sha256(blob).digest(), capsule[4:36]))
    try:
        return AESGCM(capsule[36:]).decrypt(blob[4:16], blob[20:], blob[:20])
    except InvalidTag:
        raise InvalidObject() from None
