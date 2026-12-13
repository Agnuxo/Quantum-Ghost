"""Generate or check disposable, intentionally public known answers. MIT. Francisco Angulo de Lafuente."""

import json, sys, hmac
from pathlib import Path
from unittest.mock import patch
import suite
from parties import H, need, split, xor, join
from suite import (
    h,
    SUITE,
    Identity,
    Session,
    combine,
    object_base,
    object_salt,
    share,
    AESGCM,
    verify,
    rand,
    word,
)


def sample():
    a, b = Identity.generate(), Identity.generate()
    initiator = Session("I", a, b.public, b"QGF1/public-vector")
    responder = Session("R", b, a.public, b"QGF1/public-vector")
    saved = []
    real = suite.encaps

    def capture(pk):
        ct, s = real(pk)
        saved.extend(s)
        return ct, s

    with patch.object(suite, "encaps", capture):
        one = initiator.start()
        two = responder.reply(one)
        three = initiator.confirm(two)
        four = responder.finish(three)
        initiator.accept(four)
    pub, key = suite.generate()
    ct, ss = suite.encaps(pub)
    need(ss == suite.decaps(key, ct))
    return dict(
        pkI=a.public,
        pkR=b.public,
        one=one,
        two=two,
        three=three,
        four=four,
        channelSecrets=b"".join(saved),
        ctx=rand(32),
        request=rand(32) + pub,
        ct=ct,
        objectSecrets=b"".join(ss),
        ghost=rand(32),
        u=rand(32),
        v=rand(32),
        pads=rand(96),
        ivs=rand(72),
        data=b"Quantum Ghost Live / QGF1",
    )


def derive(f):
    def triple(name):
        return tuple(f[name][i : i + 32] for i in range(0, 96, 32))

    ss = triple("channelSecrets")
    a, b, c, d = (f[k] for k in ("one", "two", "three", "four"))
    need(
        a[:101]
        == b"QGF1\x01" + H(SUITE, b"QGF1/public-vector") + H(f["pkI"]) + H(f["pkR"])
    )
    need(b[:53] == b"QGF1\x02" + h(a))
    verify(f["pkI"], a[5863:], a[:5863])
    verify(f["pkR"], b[10183:], b[:10183])
    t = h(SUITE, b"/transcript", a, b)
    for i, flight, prev, label in [(3, c, b"", b"finish/I"), (4, d, c, b"finish/R")]:
        pre = b"QGF1" + bytes([i]) + t
        need(flight == pre + hmac.digest(combine(label, t, ss), pre + prev, "sha384"))
    tr = h(SUITE, b"/traffic", a, b, c, d)
    result = dict(
        traffic=tr,
        I=combine(b"record/I", tr, ss),
        R=combine(b"record/R", tr, ss),
        binding=H(b"QGF1/channel", a, b, c, d),
    )
    g, u, v = f["ghost"], f["u"], f["v"]
    it = iter(triple("pads"))
    parts = split(xor(g, u, v), lambda n: next(it))
    ss = triple("objectSecrets")
    base = object_base(f["ctx"], f["request"], f["ct"])
    for i, (r, b) in enumerate({"A": u, "B": v, **parts}.items()):
        result[r] = share(
            "seal", r.encode(), ss[min(i, 2)], base, b, f["ivs"][12 * i : 12 * i + 12]
        )
    commits = b"".join(H(result[k]) for k in "123")
    salt = object_salt(base, result["A"], result["B"], commits)
    key = combine(b"object", salt, ss, g)
    iv = f["ivs"][-12:]
    data = f["data"]
    plain = word(len(data)) + data + bytes(4092 - len(data))
    result.update(
        base=base, salt=salt, key=key, box=iv + AESGCM(key).encrypt(iv, plain, salt)
    )
    return result


def hx(d):
    return {k: v.hex() for k, v in d.items()}


if __name__ == "__main__":
    path = Path(__file__).with_name("vectors.json")
    if sys.argv[1:] == ["--new"]:
        a = sample()
        with path.open("x") as f:
            json.dump(dict(inputs=hx(a), expected=hx(derive(a))), f, indent=2)
    item = json.loads(path.read_bytes())
    need(
        hx(derive({k: bytes.fromhex(v) for k, v in item["inputs"].items()}))
        == item["expected"]
    )
    print("PASS Python known answers")
