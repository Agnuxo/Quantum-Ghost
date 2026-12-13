"""Accelerated QGF1 laboratory runner with the original wire and verifier.
Francisco Angulo de Lafuente · MIT. Run as an isolated interpreter.
"""

import json, sys, os, time, tempfile, statistics
from pathlib import Path
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor, wait
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
if __name__ != "__main__":
    raise RuntimeError("Run as a standalone QGF1 worker")
sys.path.insert(0, str(HERE.parent / "diversity"))
import policy, suite, enrolled
from native import backend
from enrolled import Operation, clock, Lab, permit
from parties import PAIRS, H, need, Rejected

need(suite.MAGIC == b"QGF1")
sign, build = backend(os.environ["QGF_LIBCRYPTO"])
# Configure this isolated worker once before issuing any keys. No change to verification.
suite.slh = policy.slh = SimpleNamespace(
    keygen=suite.slh.keygen, sign=sign, verify=suite.slh.verify
)


class Accelerated(Operation):
    def stage(self, actors, idx, command, prior=None):
        def work(r):
            frames = {}
            for pair in PAIRS:
                if pair[idx] != r:
                    continue
                args = [] if prior is None else [prior[pair]]
                frames[pair] = self.roles[r].handshake(pair[1 - idx], command, *args)
            return frames

        jobs = [self.lab.pool.submit(work, r) for r in actors]
        wait(jobs)
        return {k: x for job in jobs for k, x in job.result().items()}

    def prepare(self, pair="12", n=31, *, data=None, consent=None):
        self.start = clock()
        self.pair = pair
        self.data = (
            data if data is not None else bytes((17 * i + 5) % 256 for i in range(n))
        )
        p = self.roles
        one = self.stage("AB", 0, "start")
        two = self.stage("B123", 1, "reply", one)
        three = self.stage("AB", 0, "confirm", two)
        four = self.stage("B123", 1, "finish", three)
        self.stage("AB", 0, "accept", four)
        self.manifest = b"".join(
            H(b"QGF1/channel", *(self.take(x[k]) for x in (one, two, three, four)))
            for k in PAIRS
        )
        for party in p.values():
            party.bind(self.manifest)
        request = self.take(p["B"].begin())

        def record(detail):
            need(
                detail["root"] == p["A"].root
                and detail["tx"] == self.e.session(self.nonce)
            )
            self.intent = detail["digest"]
            return True

        offers = p["A"].offer(request, self.data, record)
        for o in offers.values():
            self.take(o)
        records = {i: p[i].store(offers[i]) for i in "123"}
        for row in records.values():
            for packet in row.values():
                self.take(packet)
        self.acks = {i: r["A"] for i, r in records.items()}
        self.proof = self.take(
            p["B"].collect(
                offers["B"], {i: r["B"] for i, r in records.items()}, pair.encode()
            )
        )
        b = p["B"]
        need(
            b.digest == self.intent
            and b.pair == pair.encode()
            and b.manifest == self.manifest
        )
        self.z = b.final
        self.limit = min(self.e.expiry, int(time.time()) + 30)
        need(consent is not None and consent(self.intent, self.z, self.nonce) is True)
        self.permit = self.lab.operator._sign(
            permit(self.e.domain, b.tx, self.z, self.limit)
        )
        self.base = dict(
            Nonce=self.nonce,
            Manifest=self.manifest,
            Challenge=b.q,
            Digest=self.intent,
            Hashes=b.hashes,
            Pair=b.pair,
            Limit=self.limit,
            Signature=self.permit,
        )


def run():
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as top:
        lab = Lab(Path(tmp), top)
        lab.pool = top.enter_context(ThreadPoolExecutor(max_workers=4))
        rows = []
        for i in range(-1, 12):
            with ExitStack() as stack:
                start = clock()
                op = Accelerated(lab, stack)
                op.prepare(
                    ("12", "13", "23")[i % 3],
                    (1, 1063, 4092)[(i + i // 3) % 3],
                    consent=lambda *a: True,
                )
                row = op.deliver()
                row["full_ms"] = (clock() - start) / 1e6
                need(row["generated"] == 1034142 and row["routed"] == 955780)
                try:
                    op.roles["B"].release(op.grant_fixture)
                except Rejected:
                    pass
                else:
                    raise ValueError("duplicate accepted")
                if i == -1:
                    warm = row
                else:
                    rows.append(row)
        return dict(
            backend=build,
            rows=rows,
            warmup=warm,
            median=statistics.median(r["elapsed_ms"] for r in rows),
            identical_replays_denied=13,
        )


data = run()
with Path(sys.argv[1]).open("x") as f:
    json.dump(data, f, indent=2)
print("PASS QGF1 compatible run", data["median"])
