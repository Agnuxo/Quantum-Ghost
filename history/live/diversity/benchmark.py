"""Paired approved transactions and isolated primitive timing. MIT. Francisco Angulo de Lafuente."""

import sys, tempfile, platform, json, time, itertools, statistics
from pathlib import Path
from contextlib import ExitStack
from importlib.metadata import version
import enrolled
from parties import need, rand
from suite import mldsa, mlkem, slh, code, x25519

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "recovery"))
import lab as baseline


def one(f, *a):
    t = time.perf_counter_ns()
    v = f(*a)
    return v, round((time.perf_counter_ns() - t) / 1e6, 6)


def micro():
    key = rand(48)
    res = {}
    for name, provider in (
        ("ML-KEM-768", mlkem.MLKEM768PrivateKey),
        ("HQC-192", code),
        ("X25519", x25519.X25519PrivateKey),
    ):
        if name == "HQC-192":
            (pub, priv), kg = one(code.keygen)
            (ct, s), a = one(code.encaps, pub)
            t, b = one(code.decaps, priv, ct)
        elif name == "ML-KEM-768":
            priv, kg = one(provider.generate)
            (s, ct), a = one(priv.public_key().encapsulate)
            t, b = one(priv.decapsulate, ct)
        else:
            priv, kg = one(provider.generate)
            pub = priv.public_key()

            def other():
                x = provider.generate()
                return x.exchange(pub), x.public_key()

            (s, ct), a = one(other)
            t, b = one(priv.exchange, ct)
        need(s == t)
        res[name] = [kg, a, b]
    priv, kg = one(mldsa.MLDSA65PrivateKey.generate)
    sig, a = one(priv.sign, key)
    _, b = one(priv.public_key().verify, sig, key)
    res["ML-DSA-65"] = [kg, a, b]
    (pub, sk), kg = one(slh.keygen)
    sig, a = one(slh.sign, sk, key)
    _, b = one(slh.verify, pub, key, sig)
    res["SLH-DSA-SHA2-192f"] = [kg, a, b]
    return res


def run(binary):
    rows = []
    with ExitStack() as top:
        roots = [
            Path(top.enter_context(tempfile.TemporaryDirectory())) for _ in range(2)
        ]
        old = baseline.Lab(roots[0], baseline.command(str(binary)), top)
        new = enrolled.Lab(roots[1], top)
        for i, (pair, n) in enumerate(
            itertools.product(("12", "13", "23"), (1, 1063, 4092))
        ):
            row = dict(order="old-first" if i % 2 == 0 else "new-first")
            for layer in ["QGC1", "QGF1"] if i % 2 == 0 else ["QGF1", "QGC1"]:
                with ExitStack() as op:
                    if layer == "QGC1":
                        t = baseline.Operation(old, op)
                        t.prepare(pair, n)
                    else:
                        t = enrolled.Operation(new, op)
                        t.prepare(pair, n, consent=lambda *a: True)
                    row[layer] = t.deliver()
                    if layer == "QGF1":
                        row["frames"] = t.wire
                        row["enrollment"] = len(t.e.message) + len(t.sig)
                        row["permit"] = len(t.permit) + len(
                            enrolled.permit(t.e.domain, t.roles["B"].tx, t.z, t.limit)
                        )
            need(row["QGC1"]["digest"] == row["QGF1"]["digest"])
            print(
                pair,
                n,
                row["QGC1"]["elapsed_ms"],
                row["QGF1"]["elapsed_ms"],
                flush=True,
            )
            rows.append(row)
    samples = [micro() for _ in range(21)]
    return dict(
        pairs=rows,
        primitive_ms=samples,
        platform=platform.system(),
        machine=platform.machine(),
        python=platform.python_version(),
        cryptography=version("cryptography"),
        pqcrypto=version("pqcrypto"),
    )


if __name__ == "__main__":
    result = run(Path(sys.argv[1]).resolve())
    with Path(sys.argv[2]).open("x") as f:
        json.dump(result, f, indent=2)
