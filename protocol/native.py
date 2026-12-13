"""Optional OpenSSL 3.5 SLH-DSA signing backend. Francisco Angulo de Lafuente. MIT.
The operator pins a trusted local libcrypto path. Verification always uses pqcrypto.
"""

import ctypes as C
from pathlib import Path
from pqcrypto.sign.slh_dsa_sha2_192f import keygen, verify


def backend(path):
    if not Path(path).is_absolute():
        raise ValueError("absolute library path required")
    lib = C.CDLL(str(Path(path).resolve(strict=True)))
    addr, size, integer = C.c_void_p, C.c_size_t, C.c_int

    def fn(name, result, *args):
        f = getattr(lib, name)
        f.argtypes = args
        f.restype = result
        return f

    build = fn("OpenSSL_version", C.c_char_p, integer)(0).decode("ascii")
    new = fn(
        "EVP_PKEY_new_raw_private_key_ex", addr, addr, C.c_char_p, addr, addr, size
    )
    free = fn("EVP_PKEY_free", None, addr)
    context = fn("EVP_MD_CTX_new", addr)
    close = fn("EVP_MD_CTX_free", None, addr)
    init = fn("EVP_DigestSignInit", integer, addr, addr, addr, addr, addr)
    sign = fn("EVP_DigestSign", integer, addr, addr, C.POINTER(size), addr, size)

    def sign_message(sk, message):
        if type(sk) != bytes or len(sk) != 96 or type(message) != bytes:
            raise ValueError("SLH input")
        key = new(None, b"SLH-DSA-SHA2-192f", None, sk, len(sk))
        if not key:
            raise ValueError("SLH import")
        try:
            ctx = context()
            if not ctx:
                raise RuntimeError("SLH context")
            try:
                buf = C.create_string_buffer(35664)
                n = size(len(buf))
                if init(ctx, None, None, None, key) != 1:
                    raise RuntimeError("SLH init")
                if sign(
                    ctx, buf, C.byref(n), message, len(message)
                ) != 1 or n.value != len(buf):
                    raise RuntimeError("SLH sign")
                return buf.raw
            finally:
                close(ctx)
        finally:
            free(key)

    pk, sk = keygen()
    verify(pk, b"QGF2/check", sign_message(sk, b"QGF2/check"))
    return sign_message, build
