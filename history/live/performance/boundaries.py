"""State transitions and authenticated malformed test inputs. MIT. Francisco Angulo de Lafuente."""

import json, sys, threading
from pathlib import Path
from unittest.mock import patch
from exercise import Lab, check
from parties import Party, Identity, ROLES, Rejected, roster, rand
from suite import ProtocolError, Session, generate, encaps
from controls import flip


def suite():
    results = []

    def expect(name, fn, *args):
        try:
            fn(*args)
        except (ValueError, Rejected, ProtocolError):
            results.append(name)
            return
        raise AssertionError(name)

    creds = {r: (Identity.generate(), Identity.generate()) for r in ROLES}
    pins = {r: tuple(i.public for i in v) for r, v in creds.items()}
    for value in (0, -1, 2**32):
        expect("epoch " + str(value), roster, value, pins)
    for name, value in (
        ("bad length", pins["A"][0][:-1]),
        ("alias", pins["B"][1]),
        ("alias lattice", pins["B"][1][:1952] + pins["A"][0][1952:]),
        ("alias SLH", pins["A"][0][:1952] + pins["B"][1][1952:]),
    ):
        expect(name, roster, 1, {**pins, "A": (value, pins["A"][1])})
    tx = rand(32)

    def new(role, t=tx, tick=lambda: 0):
        return Party(role, creds[role][0], pins, 1, t, lambda root: True, clock=tick)

    expect("swapped role", Party, "B", creds["A"][0], pins, 1, tx, lambda r: True)
    now = [0.0]
    for name, time in (("backward", -1.0), ("exclusive expiry", 60.0)):
        now[0] = 0
        node = new("A", tick=lambda: now[0])
        now[0] = time
        expect(name, node.batch, 1)
    a = new("A")
    first, cert = a.batch(1)
    f = first["AB"]
    expect("wrong transaction", new("B", rand(32)).batch, 2, {"AB": (f, cert)})
    for tag in (b"QGC1", b"QGL2", b"QGP2", b"QGF1"):
        expect(
            "version " + tag.decode(), new("B").batch, 2, {"AB": (tag + f[4:], cert)}
        )
    for name, msg in (
        ("missing HQC", f[:1317] + f[5831:]),
        ("trailing bytes", f + b"!"),
        ("old magic", f[4:]),
    ):
        expect(name, new("B").batch, 2, {"AB": (msg, cert)})
    pk, _ = generate()
    expect("zero X25519", encaps, pk[:-32] + bytes(32))
    b = new("B")
    v = b.batch(2, {"AB": (f, cert)})[0]["AB"]
    expect("replay", b.batch, 2, {"AB": (f, cert)})
    expect("late abort", b.handshake, "A", "finish", v)
    expect("reorder", a.handshake, "B", "accept", v)
    # A policy callback pauses the first call while the second attempts entry.
    entered = threading.Event()
    resume = threading.Event()
    out = []
    n = new("A")

    def pause(root):
        entered.set()
        return resume.wait(10)

    n.policy = pause
    thread = threading.Thread(target=lambda: out.append(n.batch(1)[0]["AB"]))
    thread.start()
    try:
        check(entered.wait(5), "callback")
        expect("concurrent role call", n.batch, 1)
    finally:
        resume.set()
        thread.join(10)
    check(len(out) == 1 and len(out[0]) == 5911, "serialized")
    lab = Lab()
    try:
        send = Party._send
        for js in ("", "B"):
            for mode in ("U", "W", "wrong step", "extra byte"):
                touched = []

                def inject(self, peer, step, body, final=False):
                    if peer == "B" and (
                        (mode == "W" and step == 6 and self.role == "1")
                        or (mode != "W" and step == 4)
                    ):
                        touched.append(step)
                        if mode == "wrong step":
                            step = 6
                        elif mode == "extra byte":
                            body += b"!"
                        else:
                            body = flip(body)
                    return send(self, peer, step, body, final)

                with patch.object(Party, "_send", inject):
                    expect(("JS " if js else "Python ") + mode, lab.trial, js, "12", 31)
                check(
                    len(touched) == 1
                    and lab.here
                    == ("B.release" if mode in ("U", "W") else "B.receiver"),
                    lab.here,
                )

        def advance(self, peer, step, body, final=False):
            frame = send(self, peer, step, body, final)
            if step == 6:
                lab.clock = 61.0
            return frame

        with patch.object(Party, "_send", advance):
            expect("expiry during grant", lab.trial)
            check(lab.here == "1.witness", lab.here)
    finally:
        lab.close()
    return results


if __name__ == "__main__":
    result = suite()
    with Path(sys.argv[1]).open("x") as out:
        json.dump(result, out, indent=2)
    print("PASS", len(result), "boundary denials")
