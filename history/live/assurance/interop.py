"""Cross-process interoperability with the Go recipient, for disposable fixtures only.
Francisco Angulo de Lafuente. MIT. The broker routes encrypted frames and public metadata.
Five one-use test signers check synthetic requests in distinct OS processes.
"""

from pathlib import Path
import base64, json, sys, subprocess, time, platform, re, argparse
import multiprocessing as mp
from contextlib import ExitStack

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "quorum"))
from quorum import Identity, Party, ROLES, PAIRS, H, rand, roster, Rejected
from compact import ScheduledParty


def check(ok, why):
    if not ok:
        raise ValueError(why)


def receive(p):
    if not p.poll(30):
        raise TimeoutError("Test role stopped responding")
    return p.recv()


def signer(p, role):
    key = Identity.generate()
    p.send(key.public)
    intent = receive(p)
    if intent is None:
        return
    root, tx, manifest, digest, pair = intent
    request = receive(p)
    if request is None:
        return
    m, detail = request
    scope = H(b"QGL2/scope", root, tx, manifest)
    expected = H(b"QGL2/release", scope, detail["q"], digest, detail["hashes"], pair)
    valid = (
        detail["root"] == root
        and detail["tx"] == tx
        and detail["manifest"] == manifest
        and detail["pair"] == pair
        and detail["digest"] == digest
        and (role in "AB" or role.encode() in pair)
        and len(detail["q"]) == 32
        and len(detail["hashes"]) == 96
        and m == b"QGL2/vote" + role.encode() + expected
    )
    p.send(key._sign(m) if valid else None)


def actor(p, r, small):
    key = Identity.generate()
    p.send(key.public)
    args = receive(p)
    if args is None:
        return
    pins, tx = args
    root = roster(1, pins)
    cls = ScheduledParty if small else Party
    party = cls(r, key, pins, 1, tx, lambda x: x == root)
    p.send(True)
    committed = None

    def record(detail):
        nonlocal committed
        check(detail["root"] == root and detail["tx"] == tx, "sender transaction")
        committed = detail["digest"]
        return True

    def approve(statement, data):
        scope = H(b"QGL2/scope", root, tx, data["manifest"])
        expected = H(
            b"QGL2/release", scope, data["q"], data["digest"], data["hashes"], data["pair"]
        )
        check(data["root"] == root and data["tx"] == tx and expected == statement[10:], "binding")
        check(r != "A" or data["digest"] == committed, "intent")
        p.send(("sign", statement, data))
        return receive(p)

    try:
        while True:
            task = receive(p)
            if task is None:
                return
            op, *args = task
            try:
                if op in ("sender", "witness"):
                    args.append(approve)
                if op == "offer":
                    data = bytes((17 * i + 5) % 256 for i in range(args.pop()))
                    args.extend([data, record])
                y = getattr(party, op)(*args)
                p.send(("ok", y, committed))
            except Rejected:
                p.send(("denied",))
    finally:
        party.abort()


class Denied(Exception):
    pass


def encoded(x):
    if type(x) is bytes:
        return base64.b64encode(x).decode()
    if type(x) is dict:
        return {k: encoded(v) for k, v in x.items()}
    if type(x) is list:
        return [encoded(v) for v in x]
    return x


class Test:
    def __init__(self, exe, stack, small):
        self.stats = dict(generated=0, dispatched=0)
        self.trace = []
        self.pipes = {}

        def spawn(fn, *args):
            parent, child = mp.Pipe()
            childprocess = mp.Process(target=fn, args=(child, *args))
            childprocess.start()
            child.close()

            def close():
                try:
                    parent.send(None)
                except (OSError, EOFError):
                    pass
                childprocess.join(1)
                if childprocess.is_alive():
                    childprocess.terminate()
                    childprocess.join(3)
                parent.close()

            stack.callback(close)
            return parent

        self.sign = {r: spawn(signer, r) for r in ROLES}
        self.small = small
        for r in "A123":
            self.pipes[r] = spawn(actor, r, small)
        self.child = subprocess.Popen(exe, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

        def end():
            self.child.stdin.close()
            try:
                self.child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait()
            self.child.stdout.close()

        stack.callback(end)
        approval = {r: receive(p) for r, p in self.sign.items()}
        pins = {r: [receive(p), approval[r]] for r, p in self.pipes.items()}
        pins["B"] = [self.go("new")["Key"], approval["B"]]
        tx = self.tx = rand(32)
        self.root = roster(1, pins)
        for p in self.pipes.values():
            p.send((pins, tx))
        for p in self.pipes.values():
            check(receive(p), "init")
        self.pins = pins

    def go(self, op, **args):
        self.child.stdin.write(json.dumps(encoded({"Op": op, **args})) + "\n")
        self.child.stdin.flush()
        result = json.loads(self.child.stdout.readline())
        if not result["OK"]:
            raise Denied("B." + op)
        return {
            k: (
                {r: base64.b64decode(a) for r, a in v.items()}
                if type(v) is dict
                else base64.b64decode(v)
            )
            for k, v in result.items()
            if v and k != "OK"
        }

    def vote(self, role, m, detail):
        if role == "A":
            self.detail = detail
        self.sign[role].send((m, detail))
        sig = receive(self.sign[role])
        if sig is None:
            raise Denied(role + ".consent")
        return sig

    def call(self, r, op, *args):
        p = self.pipes[r]
        p.send((op, *args))
        response = receive(p)
        if response[0] == "sign":
            p.send(self.vote(r, response[1], response[2]))
            response = receive(p)
        if response[0] != "ok":
            raise Denied(r + "." + op)
        if op == "offer":
            self.intent = response[2]
        return response[1]

    def count(self, b, dispatched=True):
        self.stats["generated"] += len(b)
        if dispatched:
            self.stats["dispatched"] += len(b)
        self.trace.append([len(b), dispatched])
        return b

    def exercise(self, pair, n, case):
        def flip(b):
            return b[:-1] + bytes([1 ^ b[-1]])

        self.go("init", Pins=self.pins, Tx=self.tx, Compact=self.small ^ (case == "profile"))
        start = time.perf_counter_ns()
        ids = []
        for a, b in PAIRS:
            frames = []
            for j, (r, o, op) in enumerate(
                [
                    (a, b, "start"),
                    (b, a, "reply"),
                    (a, b, "confirm"),
                    (b, a, "finish"),
                    (a, b, "accept"),
                ]
            ):
                data = frames[-1] if j else None
                if case == "handshake" and r == "B" and j == 1:
                    data = flip(data)
                if r == "B":
                    msg = self.go("flight", Peer=o, Frame=data).get("Packet")
                else:
                    msg = self.call(r, "handshake", o, op, data)
                if j < 4:
                    frames.append(self.count(msg))
            ids.append(H(b"QGP2/channel", *frames))
        manifest = b"".join(ids)
        for r in self.pipes:
            self.call(r, "bind", manifest)
        request = self.count(
            self.go("begin", Manifest=flip(manifest) if case == "manifest" else manifest)["Packet"]
        )
        if case == "length":
            request = request[:-1]
        offer = self.call("A", "offer", request, n)
        for role, sign in self.sign.items():
            authorized = b"13" if case == "consent" and role == "B" else pair.encode()
            sign.send((self.root, self.tx, manifest, self.intent, authorized))
        for v in offer.values():
            self.count(v)
        sets = {i: self.call(i, "store", offer[i]) for i in "123"}
        for row in sets.values():
            for value in row.values():
                self.count(value)
        tickets = {i: y["B"] for i, y in sets.items()}
        if case == "tamper":
            tickets["1"] = flip(tickets["1"])
        proof = self.count(
            self.go(
                "collect",
                Frame=offer["B"],
                Frames=tickets,
                Pair=pair,
                Digest=flip(self.intent) if case == "intent" else self.intent,
            )["Packet"]
        )
        votes = self.call("A", "sender", proof, {i: y["A"] for i, y in sets.items()})
        for i, v in votes.items():
            self.count(v, i in pair + "B")
        vote = self.go("review", Frame=votes["B"])["Statement"]
        signature = self.vote("B", vote, self.detail)
        if case == "wrong_key":
            signature = Identity.generate()._sign(vote)
        accepted = self.go(
            "approve", Signature=flip(signature) if case == "approval" else signature
        )["Packets"]
        for i, v in accepted.items():
            self.count(v, i in pair)
        grants = {i: self.count(self.call(i, "witness", votes[i], accepted[i])) for i in pair}
        if case == "duplicate":
            grants[pair[1]] = grants[pair[0]]
        if case == "one":
            del grants[pair[1]]
        digest = self.go("release", Frames=grants)["Digest"]
        elapsed = (time.perf_counter_ns() - start) / 1e6
        check(digest == H(bytes((17 * i + 5) % 256 for i in range(n))), "wrong digest")
        if case == "twice":
            self.go("release", Frames=grants)
        return {
            **self.stats,
            "payload": n,
            "pair": pair,
            "hash": digest.hex(),
            "ms": round(elapsed, 3),
            "trace": self.trace,
        }


def run(exe):
    report = {
        "python": platform.python_version(),
        "host": platform.system(),
        "remote_recipient": len(exe) > 1,
        "profiles": {},
    }
    for small in (False, True):
        positives = []
        for pair in ("12", "13", "23"):
            for n in (1, 1063, 4092):
                with ExitStack() as stack:
                    lab = Test(exe, stack, small)
                    positives.append(lab.exercise(pair, n, None))
        checks = {
            "handshake": "B.flight",
            "manifest": "B.begin",
            "intent": "B.collect",
            "length": "A.offer",
            "tamper": "B.collect",
            "approval": "B.approve",
            "duplicate": "B.release",
            "one": "B.release",
            "twice": "B.release",
            "wrong_key": "B.approve",
            "profile": "B.flight",
            "consent": "B.consent",
        }
        negative = {}
        for case, point in checks.items():
            with ExitStack() as stack:
                try:
                    Test(exe, stack, small).exercise("12", 31, case)
                except Denied as exc:
                    check(str(exc) == point, case)
                    negative[case] = str(exc)
                else:
                    raise ValueError(case)
        traces = [p.pop("trace") for p in positives]
        check(
            all(t == traces[3 * (j // 3)] for j, t in enumerate(traces)), "length-dependent trace"
        )
        check(
            all([z[0] for z in t] == [z[0] for z in traces[0]] for t in traces),
            "pair-dependent sizes",
        )
        check(len(traces[0]) == 49, "record count")
        key = "fixed128" if small else "QGL2"
        report["profiles"][key] = {
            "positive": positives,
            "negative": negative,
            "trace_size_and_dispatch": dict(zip(("12", "13", "23"), traces[::3])),
        }
        print(
            key,
            len(positives),
            "recovered",
            len(negative),
            "refused",
            positives[0]["generated"],
            positives[0]["dispatched"],
            flush=True,
        )
    return report


if __name__ == "__main__":
    mp.freeze_support()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    parser.add_argument("output", type=Path)
    parser.add_argument("--ssh", help="Optional preconfigured OpenSSH host alias")
    args = parser.parse_args()
    if args.ssh:
        check(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", args.ssh), "host alias")
        check(re.fullmatch(r"/[0-9a-zA-Z_./-]+", args.binary), "absolute path to remote recipient")
        argv = [
            "ssh",
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=12",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ForwardAgent=no",
            args.ssh,
            args.binary,
        ]
    else:
        argv = [str(Path(args.binary).resolve())]
    report = run(argv)
    with args.output.open("x") as f:
        json.dump(report, f, indent=2)
