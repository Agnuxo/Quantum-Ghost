"""Inner signature tests with valid outer AEAD. MIT. Francisco Angulo de Lafuente."""

import json, sys
from pathlib import Path
from unittest.mock import patch
from exercise import Lab, Rejected, check
from parties import Party, ROLES
from suite import SIG


def run(lab):
    result = []
    send = Party._send
    detach = Party._detach
    for role in ROLES:
        for mode in ("omit", "primary", "counter"):
            seen = []

            def tamper(self, sig):
                if self.role == role and mode != "omit":
                    i = 3309 if mode == "counter" else 0
                    sig = sig[:i] + bytes([sig[i] ^ 1]) + sig[i + 1 :]
                return detach(self, sig)

            def inject(self, peer, step, body, final=False):
                if self.role == role and step in (4, 5, 6):
                    k = len(body) - (80 if step in (4, 5) else SIG)
                    if mode == "omit":
                        body = body[:k]
                    elif step == 6:
                        i = k + (3309 if mode == "counter" else 0)
                        body = body[:i] + bytes([body[i] ^ 1]) + body[i + 1 :]
                    seen.append(peer)
                return send(self, peer, step, body, final)

            pair = "13" if role == "3" else "12"
            target = {"A": "B.receiver", "B": "1.witness"}.get(role, "B.release")
            # Verify once with each peer implementation. Inject only in a local Python sender.
            for js in ("", "B" if role != "B" else "1"):
                seen.clear()
                with patch.object(Party, "_detach", tamper), patch.object(
                    Party, "_send", inject
                ):
                    try:
                        lab.trial(js, pair, 1)
                    except Rejected:
                        check(
                            lab.here == target and target[0] in seen,
                            (role, mode, lab.here),
                        )
                        result.append(
                            dict(source=role, change=mode, peer=target, js=bool(js))
                        )
                    else:
                        raise ValueError((role, mode))
    return result


if __name__ == "__main__":
    lab = Lab()
    try:
        out = run(lab)
    finally:
        lab.close()
    with Path(sys.argv[1]).open("x") as f:
        json.dump(out, f, indent=2)
    print("PASS", len(out), "peer denials")
