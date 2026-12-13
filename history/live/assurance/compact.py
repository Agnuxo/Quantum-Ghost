"""Opt-in QGL2 schedule-sized padding. Francisco Angulo de Lafuente. MIT.
All sizes are fixed by channel and sequence, before looking at input sizes.
"""

from hybrid import Session, step, header, word, check
from quorum import Party, PREFIX, PAIRS

# Entries are ordered by direction. Each tuple is (block size, final bit).
AB = (((4224, False), (3456, True)), ((128, False), (256, True)))
AW = (((256, False), (3456, True)), ((128, True),))
BW = (((3456, True),), ((256, False), (3456, True)))


class Scheduled(Session):
    def __init__(self, pair, side, ident, peer, context):
        super().__init__(side, ident, peer, context + b"/fixed128")
        self.table = AB if pair == "AB" else AW if pair[0] == "A" else BW

    def params(self, direction, seq):
        size, last = self.table[direction - 16][seq]
        aad = header(direction) + self._transcript + bytes([last]) + word(seq) + word(size)
        return size, last, aad

    @step("open")
    def seal(self, plaintext, final=False):
        seq = self._sent
        n, last, aad = self.params(self._tx, seq)
        check(
            type(plaintext) is bytes
            and not self._local_final
            and final is last
            and len(plaintext) <= n - 4
        )
        padded = word(len(plaintext)) + plaintext + bytes(n - 4 - len(plaintext))
        wire = aad + self._cipher(self._tx).encrypt(bytes(8) + word(seq), padded, aad)
        self._advance(True, last)
        return wire

    @step("open")
    def open(self, record):
        seq, direction = self._received, self._tx ^ 1
        n, last, aad = self.params(direction, seq)
        check(
            type(record) is bytes
            and not self._remote_final
            and len(record) == n + 78
            and record[:62] == aad
        )
        plain = self._cipher(direction).decrypt(bytes(8) + word(seq), record[62:], aad)
        length = int.from_bytes(plain[:4], "big")
        check(length <= n - 4 and not any(plain[4 + length :]))
        self._advance(False, last)
        return plain[4 : 4 + length], last


class ScheduledParty(Party):
    def __init__(self, role, identity, pins, epoch, tx, policy):
        super().__init__(role, identity, pins, epoch, tx, policy)
        for pair in PAIRS:
            if role in pair:
                other = pair.replace(role, "")
                self.links[other].abort()
                self.links[other] = Scheduled(
                    pair,
                    "I" if role == pair[0] else "R",
                    identity,
                    self.pins[other][0],
                    PREFIX + pair.encode() + self.root + tx,
                )
