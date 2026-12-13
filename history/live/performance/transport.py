"""A single-publication transport for synthetic, local tests only.
Francisco Angulo de Lafuente · MIT
"""

from concurrent.futures import ProcessPoolExecutor
from contextlib import ExitStack
from pathlib import Path
import tempfile, sys, json, os
from enrolled import Operation, Lab
from parties import H, PAIRS, need
from suite import location


def read_file(path, n):
    # A worker has no credentials, role state or signature cache.
    with open(path, "rb") as f:
        raw = f.read(n + 1)
    if len(raw) != n:
        raise ValueError("truncated or extended attachment")
    return raw, os.getpid()


class Shared(Operation):
    def __init__(self, lab, stack, workers):
        super().__init__(lab, stack)
        self.directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.readers = workers
        self.indices = {}
        self.reads = []

    def publish(self, tag, data, copies):
        need(tag not in self.indices)
        name = location(data).hex()
        with (self.directory / name).open("xb") as f:
            need(f.write(data) == len(data))
        self.objects.append((tag, len(data), copies))
        self.indices[tag] = (name, len(data))

    def load(self, tag, r, reference=None):
        name, n = self.indices[tag]
        if reference is not None:
            need(reference.hex() == name)
        blob, pid = self.readers[r].submit(read_file, self.directory / name, n).result()
        self.reads.append((tag, r, len(blob), pid))
        return blob

    def handshake(self):
        p = self.roles
        first = {}
        for i in "AB":
            first[i], blob = p[i].batch(1)
            self.publish("offer" + i, blob, len(first[i]))
        second = {}
        for j in "B123":
            requests = {}
            for k in PAIRS:
                if k[1] == j:
                    frame = first[k[0]][k]
                    requests[k] = (frame, self.load("offer" + k[0], j, frame[-48:]))
            second[j], blob = p[j].batch(2, requests)
            self.publish("reply" + j, blob, len(second[j]))
        ids = []
        for k in PAIRS:
            i, j = k
            one = self.take(first[i][k])
            two = self.take(second[j][k])
            cert = self.load("reply" + j, i, two[-48:])
            three = self.take(p[i].handshake(j, "confirm", two, cert))
            four = self.take(p[j].handshake(i, "finish", three))
            p[i].handshake(j, "accept", four)
            ids.append(H(b"QGF2/channel", one, two, three, four))
        return ids

    def sender(self):
        a = self.roles["A"]
        votes = a.sender(self.proof, self.acks, self.vote("A"))
        self.publish("voteA", a.attachment, 3)
        for r, v in votes.items():
            self.take(v, r in "B" + self.pair)
        return votes

    def receiver(self, values):
        b = self.roles["B"]
        packets = b.receiver(values["B"], self.load("voteA", "B"), self.vote("B"))
        self.publish("voteB", b.attachment, 2)
        for r, v in packets.items():
            self.take(v, r in self.pair)
        return packets

    def grants(self, a, b):
        return {
            r: self.take(
                self.roles[r].witness(
                    a[r],
                    b[r],
                    self.load("voteA", r),
                    self.load("voteB", r),
                    self.vote(r),
                )
            )
            for r in self.pair
        }


def run():
    data = []
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as st:
        lab = Lab(Path(tmp), st, 1)
        workers = {r: st.enter_context(ProcessPoolExecutor(1)) for r in "AB123"}
        for pair, n in zip(("12", "13", "23"), (1, 1063, 4092)):
            with ExitStack() as item:
                op = Shared(lab, item, workers)
                op.prepare(pair, n, consent=lambda *a: True)
                result = op.deliver()
                sizes = sorted(p.stat().st_size for p in op.directory.iterdir())
                need(len(sizes) == 8 and sizes == sorted(n for _, n, _ in op.objects))
                need(
                    len(op.reads) == 19 and len({pid for _, _, _, pid in op.reads}) == 5
                )
                for tag, n, count in op.objects:
                    need(
                        len({r for t, r, m, pid in op.reads if t == tag and m == n})
                        == count
                    )
                other = sum(size for size, sent in op.wire if sent)
                reads = sum(m for _, _, m, _ in op.reads)
                need(
                    other + sum(sizes) == result["routed"]
                    and other + reads == result["unicast"]
                )
                data.append(
                    dict(
                        pair=pair,
                        size=len(op.result),
                        digest=result["digest"],
                        direct=other,
                        one_copy=sum(sizes),
                        reader_bytes=reads,
                        files=len(sizes),
                        readers=5,
                        fetches=[r[:3] for r in op.reads],
                    )
                )
    return data


if __name__ == "__main__":
    result = run()
    with Path(sys.argv[1]).open("x") as f:
        json.dump(result, f, indent=2)
    print("PASS five local readers, eight writes and nineteen reads per release")
