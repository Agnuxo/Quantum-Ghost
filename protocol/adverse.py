"""Fault controls with isolated dummy data. No live credentials. MIT."""

import copy, json, sqlite3, sys, os, time, subprocess, tempfile
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from cryptography.exceptions import InvalidTag, InvalidSignature
from laboratory import fixture, browser, run, sample, write, need, H
from parties import Party, Rejected, unlock, rand, grant_key
import host, chunks, parties
from device import memory, websafe_decode, websafe_encode
from hashlib import sha384


def deny(fn, *args, **kw):
    try:
        fn(*args, **kw)
    except (ValueError, Rejected, InvalidTag, InvalidSignature, sqlite3.IntegrityError):
        return True
    raise AssertionError("Unexpected acceptance")


def corrupt(b, i=0):
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1 :]


def payload():
    source = sample(9201)
    cap, wire = chunks.seal(source)
    need(chunks.recover(cap, wire) == source)
    mutations = {
        "magic": corrupt(wire),
        "object": corrupt(wire, 6),
        "length": corrupt(wire, 38),
        "truncated": wire[:-1],
        "extended": wire + b"x",
        "reordered": wire[:40] + wire[4152:8264] + wire[40:4152] + wire[8264:],
        "duplicate": wire[:4152] + wire[40:4152] + wire[8264:],
        "tag": corrupt(wire, len(wire) - 1),
        "ciphertext": corrupt(wire, 55),
        "empty": b"",
        "wrong_object": chunks.seal(source)[1],
    }
    for key, bad in mutations.items():
        deny(chunks.recover, cap, bad)
        if key in ["tag", "ciphertext", "duplicate", "reordered"]:
            # Even replacing the public commitment cannot forge chunk tags.
            deny(
                chunks.recover,
                cap[:72] + chunks.h(chunks.SUITE, b"/ciphertext", bad),
                bad,
            )
    deny(chunks.recover, corrupt(cap), wire)
    deny(chunks.recover, cap[:-1], wire)
    deny(chunks.seal, b"")
    return list(mutations) + ["master", "short_capsule", "empty_input"]


def observe_keys(auth):
    data = sample(38)
    packets = {}
    approvals = []
    secrets_seen = {}
    actual = Party._send
    original = Party._approve

    def approve(p, *args):
        sig = original(p, *args)
        approvals.append(p.role)
        return sig

    def log(p, peer, step, body, final=False):
        if step == 2 and peer == "B":
            secrets_seen[p.role] = bytes(p.secret["c"])
        if step == 6:
            need(p.role in approvals and "c" not in p.secret)
        packets[p.role, peer, step] = body
        return actual(p, peer, step, body, final)

    transcript = {}

    def prepare(p, request, data, on_offer):
        result = original_offer(p, request, data, on_offer)
        transcript.update(ctx=p.ctx, q=p.q, digest=p.digest)
        return result

    original_offer = Party.offer
    with fixture(auth, data, "12") as (g, s), patch.object(
        Party, "offer", prepare
    ), patch.object(Party, "_send", log), patch.object(Party, "_approve", approve):

        def check(d):
            need(not approvals and set(secrets_seen) == {"1", "2"})
            need(secrets_seen["1"] != secrets_seen["2"])
            need(
                all(
                    v not in packet
                    for v in secrets_seen.values()
                    for packet in packets.values()
                )
            )
            transcript["final"] = d.statement
            return True

        out, result = run(g, s, data, consent=check)
        need(out == data and approvals == list("AB12"))
        deny(run, g, s, data)
        need(g.lab.operator.count == 1)
    for r in "12":
        ticket = packets[r, "B", 2]
        grant = packets[r, "B", 6][:92]
        expected = packets["A", r, 1][64:]
        args = [r, *transcript.values(), ticket, packets["B", r, 5][-32:], grant]
        need(unlock(*args) == expected)
        for pos in range(1, len(args)):
            test = args.copy()
            test[pos] = corrupt(test[pos])
            deny(unlock, *test)
        deny(unlock, *args[:-1], corrupt(grant, 48))
        # One colluding witness hands over its entire ticket key in place of its peer's.
        other = secrets_seen["2" if r == "1" else "1"]
        aad = (
            transcript["ctx"]
            + transcript["q"]
            + transcript["digest"]
            + r.encode()
            + ticket[:32]
        )
        deny(chunks.AESGCM(other).decrypt, ticket[32:44], ticket[44:], aad)
        need(
            chunks.AESGCM(secrets_seen[r]).decrypt(ticket[32:44], ticket[44:], aad)
            == expected
        )
    need(packets["1", "B", 6][:32] != packets["2", "B", 6][:32])
    return dict(
        order="AB12",
        independent_ticket_draws=2,
        changed_fields_denied_per_slot=8,
        other_ticket_key_denied=2,
        old_token_denied=True,
    )


def snapshots(auth):
    data = sample(32)
    rows = {}
    for choice in ("none", "left", "right", "both"):
        with fixture(auth, data, "12") as (g, s):
            backups = [x.db.serialize() for x in g.stores]
            need(run(g, s, data)[0] == data)
            for x, b in zip(g.stores, backups):
                if choice in (x.side, "both"):
                    with sqlite3.connect(":memory:", isolation_level=None) as clone:
                        clone.deserialize(b)
                        clone.backup(x.db)
            if choice == "both":
                need(run(g, s, data)[0] == data)
            else:
                deny(run, g, s, data)
            rows[choice] = g.lab.operator.count
    need(rows == {"none": 1, "left": 1, "right": 1, "both": 2})
    return rows


def faults(auth):
    data = sample(8239)
    rows = {}
    for fault in (
        "clock_back",
        "monotonic_back",
        "expiry",
        "nan",
        "timeout",
        "frozen_wall",
        "cancel",
        "deny",
        "bad_device",
        "old_version",
        "bad_input",
        "missing_second",
        "reapprove",
    ):
        with fixture(auth, data) as (g, s), ExitStack() as st:
            seen = []

            def trace(stage, *args):
                seen.append(stage)
                if stage == "verified":
                    if fault == "frozen_wall":
                        instant = host.time()
                        st.enter_context(
                            patch.object(host, "time", return_value=instant)
                        )
                        st.enter_context(
                            patch.object(
                                host, "monotonic", return_value=host.monotonic() + 42
                            )
                        )
                    if fault == "cancel":
                        need(g.cancel(s.token))
                    if fault == "expiry":
                        st.enter_context(
                            patch.object(host, "time", return_value=s.expires)
                        )
                    if fault == "clock_back":
                        st.enter_context(patch.object(host, "time", return_value=1))
                    if fault == "monotonic_back":
                        st.enter_context(
                            patch.object(host, "monotonic", return_value=-5)
                        )
                    if fault == "nan":
                        st.enter_context(
                            patch.object(host, "time", return_value=float("nan"))
                        )
                if stage == "committed" and fault == "timeout":
                    st.enter_context(patch.object(host, "monotonic", return_value=1e15))

            if fault == "old_version":
                deny(replace, s, version=b"QG22")
            elif fault == "bad_device":
                deny(run, g, replace(s, device=rand(32)), data)
            elif fault == "bad_input":
                deny(run, g, s, corrupt(data))
            elif fault == "deny":
                deny(run, g, s, data, consent=lambda d: False)
            elif fault in ("missing_second", "reapprove"):
                decisions = []

                def ok(event):
                    decisions.append(event)
                    return True

                def membership():
                    if fault == "missing_second" and "fenced" in seen:
                        return ""
                    if fault == "reapprove" and "first_grant" in seen:
                        return "".join(k for k in "123" if k != decisions[0].pair[0])
                    return "123"

                if fault == "missing_second":
                    deny(
                        run, g, s, data, consent=ok, available=membership, observe=trace
                    )
                    need(seen[-1] == "fenced")
                else:
                    clear, counts = run(
                        g, s, data, consent=ok, available=membership, observe=trace
                    )
                    need(
                        clear == data
                        and len(decisions) == 2
                        and counts["signers"] == 7
                        and counts["replacements"] == 1
                    )
                    need(
                        all(
                            getattr(decisions[0], k) != getattr(decisions[1], k)
                            for k in ("domain", "pair", "lease", "statement")
                        )
                    )
            else:
                deny(run, g, s, data, observe=trace)
                need(seen[-1] == ("committed" if fault == "timeout" else "verified"))
            rows[fault] = dict(
                assertions=g.lab.operator.count, last=seen[-1] if seen else None
            )
    return rows


def clock_and_silence(auth):
    import device, queue, threading

    # Charge worker startup against a one-second residual challenge budget.
    with patch.object(threading.Thread, "start"), patch.object(
        queue.Queue, "get", side_effect=queue.Empty
    ) as wait:
        with patch.object(device.time, "monotonic", side_effect=[10.0, 10.4]):
            try:
                device.assertion(None, {}, 10.0, 11.0)
            except TimeoutError:
                need(abs(wait.call_args.kwargs["timeout"] - 0.6) < 1e-10)
            else:
                raise AssertionError("Silent adapter accepted")
        for ready in (9.99, 11.0, float("nan")):
            with patch.object(device.time, "monotonic", side_effect=[10.0, ready]):
                deny(device.assertion, None, {}, 10.0, 11.0)
        need(wait.call_count == 1)

    data = sample(32)
    with fixture(auth, data, "12") as (g, s):
        for name, value in [
            ("time", float("-inf")),
            ("time", 0),
            ("time", float("nan")),
            ("monotonic", float("-inf")),
            ("monotonic", float("nan")),
        ]:
            with patch.object(host, name, return_value=value):
                deny(host._Run, g, s, None, None, None)
        held = threading.Event()
        started = threading.Event()
        ended = threading.Event()

        def silent(*args):
            started.set()
            held.wait(45)
            ended.set()
            raise TimeoutError("late synthetic response")

        try:
            with patch.object(auth[0], "ask", silent):
                before = time.monotonic()
                try:
                    run(g, s, data)
                except TimeoutError as e:
                    need(str(e) == "Authenticator did not respond")
                else:
                    raise AssertionError("Silent authenticator accepted")
                elapsed = time.monotonic() - before
            need(
                started.is_set()
                and not ended.is_set()
                and auth[1].pending is None
                and not g.lock.locked()
            )
            need(g.lab.operator.count == 0)
            deny(run, g, s, data)
        finally:
            held.set()
            need(ended.wait(5))
    return dict(
        invalid_initial_samples=5,
        startup_clock_controls=4,
        silent_request_denied=True,
        lock_released=True,
        pending_cleared=True,
        elapsed_seconds=elapsed,
    )


def fork(auth):
    data = sample(32)
    evidence = {}
    with browser() as other, fixture(auth, data, "12") as (g, s):

        def inspect(issuer, message, frozen):
            gate = issuer.gate

            def snapshot():
                branch = copy.copy(gate)
                branch.pending = copy.deepcopy(gate.pending)
                return branch

            # Copy all client continuation data at the pending WebAuthn request.
            left, right = memory(json.loads(frozen)), memory(json.loads(frozen))
            need(left == right == frozen)
            # Distinct browser processes, distinct CTAP2 credentials, same RP and challenge.
            second = json.loads(right)
            second["publicKey"]["allowCredentials"][0]["id"] = websafe_encode(
                other[1].credential.credential_id
            )
            wrong = other[0].ask("get", second)
            deny(snapshot().finish, message, wrong)
            no_uv = issuer.endpoint.ask("noUV", json.loads(right))
            need(not websafe_decode(no_uv["response"]["authenticatorData"])[32] & 4)
            deny(snapshot().finish, message, no_uv)
            branch1, branch2 = snapshot(), snapshot()
            a = issuer.endpoint.ask("get", json.loads(left))
            need(branch1.finish(message, a))
            deny(branch1.finish, message, a)
            # An independently restored verifier has forgotten consumption.
            need(branch2.finish(message, a))
            deny(snapshot().finish, corrupt(message), a)
            bad = copy.deepcopy(a)
            sig = websafe_decode(a["response"]["signature"])
            bad["response"]["signature"] = websafe_encode(corrupt(sig))
            deny(snapshot().finish, message, bad)
            # The copy can also obtain a new assertion if it can invoke the same authenticator.
            first = snapshot()
            b = issuer.endpoint.ask("get", json.loads(right))
            need(first.finish(message, b))
            deny(first.finish, message, a)
            evidence.update(
                client_state_bytes=len(left),
                separate_authenticator=False,
                without_uv=False,
                first_with_enrolled_device=True,
                same_verifier_replay=False,
                restored_verifier_replay=True,
                copy_with_device_first=True,
                changed_message=False,
                changed_signature=False,
            )

        g.lab.operator.inspector = inspect
        result, counts = run(g, s, data)
        need(result == data)
        evidence.update(
            after_release_copy=(bytes(bytearray(result)) == data),
            ordinary_delivery=True,
        )
    orders = []
    endpoint, gate = auth
    for priority in ((0, 1), (1, 0)):
        context = rand(32)
        state = memory(gate.begin(context))
        clients = [json.loads(state), json.loads(state)]
        assertions = [endpoint.ask("get", clients[index]) for index in priority]
        need(gate.finish(context, assertions[0]))
        deny(gate.finish, context, assertions[1])
        orders.append(
            dict(first=priority[0], accepted=[priority[0]], denied=[priority[1]])
        )
    with fixture(auth, data, "12") as (g, s):
        issuer = g.lab.operator
        with patch.object(endpoint, "ask", side_effect=TimeoutError()):
            try:
                issuer._sign(
                    b"QGO1/allow"
                    + bytes(96)
                    + (int(time.time()) + 30).to_bytes(8, "big")
                )
            except TimeoutError:
                pass
            else:
                raise AssertionError("missing timeout")
        need(gate.pending is None)
        need(run(g, s, data)[0] == data)
    evidence.update(orders=orders, timeout_recovered=True)
    return evidence


MARKER = b"QGO1-SYNTHETIC-CLEAR-BYTES-CHECK-90c661ca"


class Peer:
    def ask(self, kind, options):
        print(json.dumps([kind, options]), flush=True)
        return json.loads(sys.stdin.readline())


def child(stage, folder):
    from device import register

    data = MARKER * 300
    endpoint = Peer()
    with fixture((endpoint, register(endpoint)), data, "12", path=folder) as (g, s):

        def trace(at, *extra):
            if stage == at:
                os._exit(37)

        run(g, s, data, observe=trace)
    raise RuntimeError("Missed interruption")


def crashes():
    from device import Simulator

    rows = {}
    for stage in ["sealed", "decryption", "verified", "committed"]:
        with tempfile.TemporaryDirectory() as t:
            p = Path(t)
            simulator = Simulator()
            try:
                with subprocess.Popen(
                    [sys.executable, "-B", __file__, stage, t],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    text=True,
                    env={**os.environ, "TEMP": t, "TMP": t},
                ) as c:
                    for line in c.stdout:
                        kind, options = json.loads(line)
                        need(kind in ("get", "create"))
                        answer = simulator.ask(kind, options)
                        c.stdin.write(json.dumps(answer) + "\n")
                        c.stdin.flush()
                    need(c.wait(timeout=60) == 37)
            finally:
                simulator.close()
            files = [f for f in p.rglob("*") if f.is_file()]
            need(len(files) >= 7 and not any(MARKER in f.read_bytes() for f in files))
            need(all(f.suffix in (".sqlite", ".db") for f in files))
            rows[stage] = dict(
                exit=c.returncode, scanned=len(files), plaintext_marker=False
            )
        need(not p.exists())
        rows[stage]["fixture_removed"] = True
    return rows


if __name__ == "__main__":
    if len(sys.argv) == 3:
        child(sys.argv[1], Path(sys.argv[2]))
    else:
        results = {"payload": payload()}
        with browser() as auth:
            for task in (fork, observe_keys, snapshots, faults, clock_and_silence):
                results[task.__name__] = task(auth)
                print("PASS", task.__name__, flush=True)
        results["crashes"] = crashes()
        print("PASS crashes", flush=True)
        write(sys.argv[1], results)
