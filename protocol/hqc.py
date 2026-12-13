"""Local HQC provider for the serialized Node fixture. MIT. Francisco Angulo de Lafuente."""

import json, sys
from pqcrypto.kem import hqc_192

for line in sys.stdin:
    try:
        op, *fields = json.loads(line)
        method = {
            "keygen": hqc_192.keygen,
            "encaps": hqc_192.encaps,
            "decaps": hqc_192.decaps,
        }[op]
        res = method(*map(bytes.fromhex, fields))
        print(
            json.dumps([v.hex() for v in (res if isinstance(res, tuple) else (res,))]),
            flush=True,
        )
    except Exception:
        print("null", flush=True)
