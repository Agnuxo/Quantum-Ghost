"""Synthetic regression controls for the specification review. MIT.
Francisco Angulo de Lafuente. No live service or external input.
"""

from exercise import Lab, check, Rejected
import parties
from unittest.mock import patch

RealAES = parties.AESGCM


class NoncanonicalFixture:
    variant = "zero"

    def __init__(self, k):
        self.cipher = RealAES(k)

    def encrypt(self, iv, b, aad):
        if len(b) == 4096:
            b = bytes(4096) if self.variant == "zero" else b[:-1] + b"\x01"
        return self.cipher.encrypt(iv, b, aad)

    def decrypt(self, iv, b, aad):
        return self.cipher.decrypt(iv, b, aad)


def refuse(lab, js, pair, case, where):
    try:
        lab.trial(js, pair, 1, case)
    except Rejected:
        check(lab.here == where, (case, lab.here))
    else:
        raise ValueError(case)
    print(
        "Blocked",
        case or NoncanonicalFixture.variant,
        "at",
        where,
        "JS roles",
        js or "none",
    )


if __name__ == "__main__":
    lab = Lab()
    try:
        for js in ("", "AB123"):
            check(
                lab.trial(js, "12", 1, "offline")["bytes"] == 1034142,
                "offline tolerance",
            )
            print(
                "Passed unused witness shutdown after both step 2 deliveries",
                js or "Python",
            )
            refuse(lab, js, "12", "missing-ticket", "B.collect")
            refuse(lab, js, "12", "missing-ack", "A.sender")
            refuse(lab, js, "12", "no-intent", "A.offer")
            refuse(lab, js, "13", "wrong-pair", "3.witness")
        refuse(lab, "AB123", "12", "pending-1", "1.witness")
        refuse(lab, "AB123", "12", "pending-B", "B.receiver")
        refuse(lab, "", "12", "mutable", "B.collect")
        refuse(lab, "AB123", "12", "cancel-offer", "A.offer")
        refuse(lab, "AB123", "12", "cancel-vote", "B.receiver")
        with patch.object(parties, "AESGCM", NoncanonicalFixture):
            for variant in ("zero", "nonzero padding"):
                NoncanonicalFixture.variant = variant
                for js in ("", "B"):
                    refuse(lab, js, "12", "", "B.release")
    finally:
        lab.close()
