"""Synthetic, explicitly scripted interoperability checks. Do not expose this adapter.
Francisco Angulo de Lafuente • MIT. Run from the selected directory.
"""

import json, sys, subprocess, statistics, time, platform, itertools
from pathlib import Path
import os
from parties import (
    Party,
    Identity,
    H,
    ROLES,
    PAIRS,
    rand,
    roster,
    split,
    join,
    xor,
    Rejected,
    verify,
    exact,
)
from suite import location
from cryptography import __version__ as crypto_version
from cryptography.exceptions import InvalidSignature


def check(ok, why):
    if not ok:
        raise ValueError(why)


def mapbytes(x, f):
    if isinstance(x, dict):
        return {k: mapbytes(v, f) for k, v in x.items()}
    if isinstance(x, (tuple, list)):
        return [mapbytes(v, f) for v in x]
    if x is None:
        return None
    return f(x)


class Lab:
    def __init__(self):
        self.js = subprocess.Popen(
            ["node", "fixtures.mjs"],
            env={**os.environ, "QGF_PYTHON": sys.executable},
            cwd=Path(__file__).parent,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )

    def rpc(self, r, op, *args, mode="", cmd=None):
        data = {
            "role": r,
            "op": op,
            "args": mapbytes(args, bytes.hex),
            "cmd": cmd,
            "mode": mode,
        }
        self.js.stdin.write(json.dumps(data) + "\n")
        self.js.stdin.flush()
        result = json.loads(self.js.stdout.readline())
        if not result["ok"]:
            raise Rejected("JS")
        return mapbytes(result["val"], bytes.fromhex)

    def close(self):
        self.js.stdin.close()
        check(self.js.wait(timeout=8) == 0, "Node exit")

    def call(self, r, op, *args, mode="", cmd=None):
        self.here = r + "." + op + ("." + str(cmd[1]) if cmd else "")
        if r in self.javascript:
            value = self.rpc(r, op, *args, mode=mode, cmd=cmd)
            if mode == "cancel":
                check(value == b"cancelled", "callback invoked after cancellation")
                raise Rejected()
            return value
        if op == "batch":
            return self.nodes[r].batch(cmd[1], *args)
        if op == "attachment":
            return self.nodes[r].attachment
        if cmd:
            return self.nodes[r].handshake(*cmd, *args)
        if op == "offer":

            def on_offer(details):
                self.intent = details
                return mode != "refuse"

            args += (on_offer,)
        if op in ("sender", "receiver", "witness"):

            def approve(m, meta):
                if r == "A":
                    check(
                        all(
                            meta[k] == self.intent[k] for k in ("root", "tx", "digest")
                        ),
                        "object intent",
                    )
                scope = H(b"QG22/scope", meta["root"], meta["tx"], meta["manifest"])
                check(
                    H(
                        b"QG22/release",
                        scope,
                        meta["q"],
                        meta["digest"],
                        meta["hashes"],
                        meta["pair"],
                    )
                    == m[10:],
                    "binding",
                )
                if mode == "deny":
                    raise Rejected()
                if mode == "changed":
                    m = m[:-1] + bytes([m[-1] ^ 1])
                return self.keys[r][0 if mode == "transport" else 1]._sign(m)

            args += (approve,)
        return getattr(self.nodes[r], op)(*args)

    def account(self, p):
        for frame in p.values() if isinstance(p, dict) else [p]:
            check(83 <= len(frame) <= 40078, "record range")
            self.frames.append(len(frame))
            self.total += len(frame)
        return p

    def trial(
        self,
        javascript="",
        pair="12",
        n=1,
        case="",
        stop=None,
        *,
        chunk=None,
        operation=None,
    ):
        self.chunk = chunk
        self.operation = operation
        self.javascript = javascript
        self.nodes = {}
        self.keys = {}
        self.here = "start"
        self.total = 0
        self.frames = []
        self.revoked = False
        self.clock = 0.0
        try:
            return self.execute(pair, n, case, stop)
        finally:
            for node in self.nodes.values():
                node.abort()
                check(node.state == "dead" and not node.secret, "pending secret")
            self.keys.clear()
            self.rpc("", "clear")

    def execute(self, pair, n, case, stop):
        pins = {}
        for r in ROLES:
            if r in self.javascript:
                pins[r] = self.rpc(r, "new")
            else:
                x = self.keys[r] = [Identity.generate(), Identity.generate()]
                pins[r] = [k.public for k in x]
        tx = rand(32) if self.operation is None else self.operation
        root = roster(1, pins)
        for r in ROLES:
            if r in self.javascript:
                self.rpc(r, "init", pins, tx)
            else:
                self.nodes[r] = Party(
                    r,
                    self.keys[r][0],
                    pins,
                    1,
                    tx,
                    lambda v: v == root and not self.revoked,
                    clock=lambda: self.clock,
                )

        def flip(b, pos=-1):
            s = bytearray(b)
            s[pos] ^= 1
            return bytes(s)

        def flag(r):
            return (
                case.split("-")[0]
                if case
                in (f"deny-{r}", f"transport-{r}", f"changed-{r}", f"pending-{r}")
                else ""
            )

        def change(b, key):
            return flip(b) if case == key else b

        def halted(i):
            if stop == i:
                for r in ROLES:
                    self.call(r, "abort")
                try:
                    self.call("B", "release", {})
                except Rejected:
                    return True
                raise ValueError("Read after abort")
            return False

        start = time.perf_counter_ns()
        ids = []

        def meter(f):
            self.frames.append(len(f))
            self.total += len(f)
            return f

        def mutate(x, i):
            if case.startswith(f"h{i}."):
                return flip(x, int(case.split(".")[1]))
            return x

        def incoming(data, k, no):
            frames, cert = data
            frame = frames[k]
            if k == "AB":
                frame = mutate(frame, no)
                if case == f"absent{no}":
                    cert = b""
                if case == f"mismatch{no}":
                    cert = flip(cert)
                if case in (f"primary{no}", f"second{no}", f"sibling{no}"):
                    cert = flip(
                        cert,
                        (
                            -38973
                            if case.startswith("primary")
                            else -1 if case.startswith("second") else 48
                        ),
                    )
                    frame = frame[:-48] + location(cert)
                if case == f"downgrade{no}":
                    frame = b"QGF2" + frame[4:]
            return frame, cert

        first = {r: self.call(r, "batch", cmd=[None, 1]) for r in "AB"}
        second = {
            r: self.call(
                r,
                "batch",
                {k: incoming(first[k[0]], k, 1) for k in PAIRS if k[1] == r},
                cmd=[None, 2],
            )
            for r in "B12"
        }
        for _, cert in [*first.values(), *second.values()]:
            meter(cert)
        for k in PAIRS:
            a, b = k
            one = meter(first[a][0][k])
            two = meter(second[b][0][k])
            three = meter(
                self.call(
                    a, "handshake", *incoming(second[b], k, 2), cmd=[b, "confirm"]
                )
            )
            four = meter(
                self.call(
                    b,
                    "handshake",
                    mutate(three, 3) if k == "AB" else three,
                    cmd=[a, "finish"],
                )
            )
            self.call(
                a,
                "handshake",
                mutate(four, 4) if k == "AB" else four,
                cmd=[b, "accept"],
            )
            ids.append(H(b"QG22/channel", one, two, three, four))
        for r in ROLES:
            m = b"".join(ids)
            self.call(r, "bind", flip(m, 0) if case == "manifest" and r == "A" else m)
        mid = time.perf_counter_ns()
        if halted(0):
            return
        payload = bytes((17 * i + 5) % 256 for i in range(n))
        if self.chunk is not None:
            payload = self.chunk
        request = self.account(self.call("B", "begin"))
        if case == "save":
            self.saved = request
        if case == "session":
            request = self.saved
        if case.startswith("record."):
            request = flip(request, int(case.split(".")[1]))
        if halted(1):
            return
        offers = self.account(
            self.call(
                "A",
                "offer",
                request,
                payload,
                mode=(
                    "refuse"
                    if case == "no-intent"
                    else "cancel" if case == "cancel-offer" else ""
                ),
            )
        )
        if halted(2):
            return
        sets = {
            i: self.account(self.call(i, "store", change(offers[i], "deposit" + i)))
            for i in "12"
        }
        if halted(3):
            return
        tickets = {i: change(sets[i]["B"], "ticket" + i) for i in "12"}
        proofs = {i: change(sets[i]["A"], "ack" + i) for i in "12"}
        if case == "missing-ticket":
            del tickets["2"]
        if case == "missing-ack":
            del proofs["2"]
        selected = pair if len(pair) == 2 else "12"
        if case == "wrong-pair":
            selected = "13"
        proof = self.account(
            self.call(
                "B",
                "collect",
                change(offers["B"], "offer"),
                tickets,
                (
                    bytearray(selected.encode())
                    if case == "mutable"
                    else selected.encode()
                ),
            )
        )
        if halted(4):
            return
        if case in ("expired", "revoked"):
            self.clock = 61.0 if case == "expired" else 0.0
            self.revoked = case == "revoked"
            self.rpc("", case)
        votes = self.account(
            self.call("A", "sender", change(proof, "proof"), proofs, mode=flag("A"))
        )
        blob_a = meter(self.call("A", "attachment"))
        if case == "save":
            self.saved_a = blob_a
        if halted(5):
            return
        decisions = self.account(
            self.call(
                "B",
                "receiver",
                change(votes["B"], "u"),
                (
                    b""
                    if case == "noA"
                    else self.saved_a if case == "staleA" else change(blob_a, "alterA")
                ),
                mode="cancel" if case == "cancel-vote" else flag("B"),
            )
        )
        blob_b = meter(self.call("B", "attachment"))
        if halted(6):
            return
        grants = {}
        for i in pair:
            grants[i] = self.account(
                self.call(
                    i,
                    "witness",
                    change(votes[i], "vote" + i),
                    change(decisions[i], "decision" + i),
                    blob_b if case == "swap" else change(blob_a, "alterWA"),
                    b"" if case == "noB" else change(blob_b, "alterB"),
                    mode=flag(i),
                )
            )
            if case == "reuse" and i == pair[0]:
                self.call(i, "witness", votes[i], decisions[i], blob_a, blob_b)
            if halted(7 + len(grants) - 1):
                return
        if case == "duplicate":
            grants[pair[1]] = grants[pair[0]]
        for k in grants:
            grants[k] = change(grants[k], "grant" + k)
        actual = self.call("B", "release", grants)
        end = time.perf_counter_ns()
        check(actual == payload, "content mismatch")
        self.result = actual
        if case == "twice":
            self.call("B", "release", grants)
        check(len(self.frames) == 43, "frame count")
        check(self.total == 456307, self.total)
        return {
            "js_roles": self.javascript,
            "witnesses": pair,
            "payload": n,
            "sha256": H(payload).hex(),
            "bytes": self.total,
            "handshake_ms": round((mid - start) / 1e6, 3),
            "total_ms": round((end - start) / 1e6, 3),
        }


def vector(lab):
    mask = bytes(range(32))
    draws = [bytes(range(i, i + 32)) for i in (23, 65, 112)]
    items = iter(draws)
    shares = split(mask, lambda n: next(items))
    js = lab.rpc("", "vector", mask, draws)
    check(js == [shares, mask], "JS sharing")
    for pair in ("12",):
        check(join({r: shares[r] for r in pair}) == mask, "Python pair")
    return mapbytes(
        {"public_mask": mask, "public_pads": draws, "fragments": shares}, bytes.hex
    )


def suite(lab):
    positives = []
    for roles in ("", "A", "B", "12", "A1", "B2", "AB12"):
        for pair, n in zip(("12",) * 3, (1, 1063, 4092)):
            positives.append(lab.trial(roles, pair, n, "save"))
    print("Approved", len(positives), flush=True)
    cases = {
        k: ("12", v)
        for k, v in {
            "session": "A.offer",
            "manifest": "A.bind",
            "offer": "B.collect",
            "proof": "A.sender",
            "u": "B.receiver",
            "expired": "A.sender",
            "revoked": "A.sender",
            "twice": "B.release",
            "reuse": "1.witness",
            "duplicate": "B.release",
        }.items()
    }
    cases["one"] = ("1", "B.release")
    cases["none"] = ("", "B.release")
    for role, op in zip(ROLES, ["sender", "receiver", "witness", "witness"]):
        for mode in ("deny", "transport", "changed"):
            cases[mode + "-" + role] = ("12", role + "." + op)
    for i in "12":
        for tag, event in [
            ("ticket", "B.collect"),
            ("ack", "A.sender"),
            ("deposit", i + ".store"),
            ("vote", i + ".witness"),
            ("decision", i + ".witness"),
            ("grant", "B.release"),
        ]:
            cases[tag + i] = ("12", event)
    for flight, positions, op in [
        (1, [0, 4, 5, 37, 69, 101, 133, 1317, 5831, 5863, 5910], "B.batch.2"),
        (2, [0, 4, 5, 53, 85, 1173, 10151, 10183, 10230], "A.handshake.confirm"),
        (3, [0, 4, 5, 53], "B.handshake.finish"),
        (4, [0, 4, 5, 53], "A.handshake.accept"),
    ]:
        for pos in positions:
            cases[f"h{flight}.{pos}"] = ("12", op)
    for pos in [0, 4, 5, 53, 54, 58, 62, 5844]:
        cases["record." + str(pos)] = ("12", "A.offer")
    for no, stage in [(1, "B.batch.2"), (2, "A.handshake.confirm")]:
        for tag in ("absent", "mismatch", "primary", "second", "downgrade"):
            cases[tag + str(no)] = ("12", stage)
    cases["sibling1"] = ("12", "B.batch.2")
    for tag in ("noA", "staleA", "alterA"):
        cases[tag] = ("12", "B.receiver")
    for tag in ("noB", "alterB", "swap", "alterWA"):
        cases[tag] = ("12", "1.witness")
    for tag, event in [
        ("missing-ticket", "B.collect"),
        ("missing-ack", "A.sender"),
        ("wrong-pair", "B.collect"),
        ("no-intent", "A.offer"),
    ]:
        cases[tag] = ("12", event)
    neg = []
    for js in ("", "AB12"):
        for case, (pair, expected) in cases.items():
            try:
                lab.trial(js, pair, 1, case)
            except Rejected:
                check(lab.here == expected, (case, lab.here, expected))
                neg.append(
                    dict(js=bool(js), case=case, expected=expected, observed=lab.here)
                )
            else:
                raise ValueError(case)
        for n in (0, 4093):
            try:
                lab.trial(js, n=n)
            except Rejected:
                check(lab.here == "A.offer", "length")
                neg.append(
                    dict(
                        js=bool(js),
                        case="input-" + str(n),
                        expected="A.offer",
                        observed=lab.here,
                    )
                )
            else:
                raise ValueError("size")
        for i in range(9):
            check(lab.trial(js, stop=i) is None, "abort")
            neg.append(
                dict(
                    js=bool(js),
                    case=f"abort-{i}",
                    expected="B.release",
                    observed=lab.here,
                )
            )
        print("Checked refusals", len(neg), flush=True)
    return dict(
        positive=positives,
        negative=neg,
        sharing=vector(lab),
        duration_scope="Wall clock after generating credentials and before cleanup. Includes loopback host calls and local process IPC. Excludes real network delay.",
        environment={
            "python": platform.python_version(),
            "node": subprocess.check_output(["node", "--version"], text=True).strip(),
            "cryptography": crypto_version,
            "os": platform.system(),
        },
    )


if __name__ == "__main__":
    lab = Lab()
    try:
        if len(sys.argv) == 1:
            print(lab.trial("A1", "12", 1063))
        else:
            report = suite(lab)
            with Path(sys.argv[1]).open("x") as out:
                json.dump(report, out, indent=2)
    finally:
        lab.close()
