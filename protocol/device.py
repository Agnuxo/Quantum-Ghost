"""Mandatory local verification for QGO1 object permits. MIT. Francisco Angulo de Lafuente."""

import json
from contextlib import ExitStack
from pathlib import Path
import subprocess, sys, time, tempfile
from importlib.metadata import version
from fido2.server import Fido2Server, reject_cross_origin
from fido2.webauthn import (
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    UserVerificationRequirement,
)
from fido2.utils import websafe_decode, websafe_encode
from parties import H, need, Rejected, rand

REQUIRED = UserVerificationRequirement.REQUIRED


class UserGate:
    def __init__(self, rp, origin):
        self.server = Fido2Server(
            PublicKeyCredentialRpEntity(id=rp, name="QGO1 laboratory"),
            verify_top_origin=reject_cross_origin,
            verify_origin=lambda supplied: supplied == origin,
        )
        self.credential = None
        self.pending = None
        self.registration = None

    def enroll_begin(self):
        need(self.credential is None and self.registration is None)
        opts, self.registration = self.server.register_begin(
            PublicKeyCredentialUserEntity(
                id=rand(32), name="Synthetic participant", display_name="Test only"
            ),
            user_verification=REQUIRED,
        )
        return dict(opts)

    def enroll_end(self, response):
        state, self.registration = self.registration, None
        need(state is not None)
        att = self.server.register_complete(state, response)
        need(att.credential_data is not None)
        need(not int(att.flags) & 0x18)
        self.credential = att.credential_data

    def begin(self, message):
        if self.pending is not None and time.monotonic() >= self.pending[-1]:
            self.pending = None
        need(self.credential is not None and self.pending is None)
        nonce = rand(32)
        challenge = H(b"QGO1/user-verification", nonce, message)
        opts, state = self.server.authenticate_begin(
            [self.credential], user_verification=REQUIRED, challenge=challenge
        )
        start = time.monotonic()
        self.pending = (H(message), state, start, start + 30)
        return dict(opts)

    def finish(self, message, response):
        pending, self.pending = self.pending, None
        need(pending is not None)
        expected, state, start, until = pending
        first = time.monotonic()
        need(H(message) == expected and start <= first < until)
        raw = websafe_decode(response["response"]["authenticatorData"])
        need(len(raw) >= 37 and not (raw[32] & 0x18))
        credential = self.server.authenticate_complete(
            state, [self.credential], response
        )
        need(
            credential.credential_id == self.credential.credential_id
            and first <= time.monotonic() < until
        )
        return True


class Simulator:
    def __init__(self):
        self.p = subprocess.Popen(
            ["node", str(Path(__file__).with_name("virtual.cjs"))],
            text=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )
        self.version = json.loads(self.p.stdout.readline())["version"]

    def ask(self, kind, options):
        self.p.stdin.write(json.dumps(dict(kind=kind, options=options)) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def close(self):
        self.p.stdin.close()
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        self.p.stdout.close()


"""QGO1 verified issuer. Browser launch is restricted to the synthetic test adapter."""
import hashlib, copy


def assertion(endpoint, options, start, end):
    """Bound waiting for the authenticator. Late replies cannot enter another request."""
    import queue, threading, math

    answer = queue.Queue(1)

    def receive():
        try:
            value = endpoint.ask("get", options)
        except Exception as error:
            answer.put((False, error))
        else:
            answer.put((True, value))

    first = time.monotonic()
    need(
        math.isfinite(first)
        and start <= first < end
        and math.isfinite(end)
        and end - first <= 30
    )
    threading.Thread(target=receive, daemon=True).start()
    ready = time.monotonic()
    need(first <= ready < end)
    try:
        ok, value = answer.get(timeout=end - ready)
    except queue.Empty:
        raise TimeoutError("Authenticator did not respond") from None
    if not ok:
        raise value
    need(ready <= time.monotonic() < end)
    return value


class Issuer:
    def __init__(self, signer, gate, endpoint):
        self.signer = signer
        self.public = signer.public
        self.gate = gate
        self.device = H(b"QGO1/device", bytes(gate.credential))
        self.endpoint = endpoint
        self.count = 0
        self.sizes = []
        self.inspector = None

    def _sign(self, message):
        need(message.startswith(b"QGO1/allow") and len(message) == 114)
        need(self.device == H(b"QGO1/device", bytes(self.gate.credential)))
        options = self.gate.begin(message)
        pending = self.gate.pending
        try:
            frozen = memory(options)
            if self.inspector is not None:
                self.inspector(self, message, frozen)
            answer = assertion(
                self.endpoint, json.loads(frozen), pending[-2], pending[-1]
            )
            need(self.gate.finish(message, answer))
        finally:
            if self.gate.pending is pending:
                self.gate.pending = None
        self.sizes.append([len(frozen), len(memory(answer))])
        need(time.time() < int.from_bytes(message[-8:], "big"))
        self.count += 1
        return self.signer._sign(message)


def memory(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def register(endpoint):
    gate = UserGate("approval.test", "https://approval.test")
    gate.enroll_end(endpoint.ask("create", gate.enroll_begin()))
    return gate
