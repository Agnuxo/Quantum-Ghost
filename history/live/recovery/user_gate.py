"""An optional WebAuthn check before signing the post-quantum permit.
Francisco Angulo de Lafuente. MIT. The test enrolls only a virtual credential.
"""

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
from dual import H, need, Rejected
from quorum import rand
from lab import Lab, Operation, refused
from pipe_client import command

REQUIRED = UserVerificationRequirement.REQUIRED


class UserGate:
    def __init__(self, rp, origin):
        self.server = Fido2Server(
            PublicKeyCredentialRpEntity(id=rp, name="QGC1 laboratory"),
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
        self.credential = att.credential_data

    def begin(self, message):
        need(self.credential is not None and self.pending is None)
        nonce = rand(32)
        challenge = H(b"QGC1/user-verification", nonce, message)
        opts, state = self.server.authenticate_begin(
            [self.credential], user_verification=REQUIRED, challenge=challenge
        )
        self.pending = (H(message), state, time.monotonic() + 30)
        return dict(opts)

    def finish(self, message, response):
        pending, self.pending = self.pending, None
        need(pending is not None)
        expected, state, until = pending
        need(H(message) == expected and time.monotonic() < until)
        credential = self.server.authenticate_complete(state, [self.credential], response)
        need(credential.credential_id == self.credential.credential_id and time.monotonic() < until)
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


class VerifiedIssuer:
    def __init__(self, signer, gate, browser):
        self.signer = signer
        self.public = signer.public
        self.gate = gate
        self.browser = browser
        self.count = 0

    def _sign(self, message):
        need(message.startswith(b"QGC1/allow") and len(message) == 114)
        response = self.browser.ask("get", self.gate.begin(message))
        need(self.gate.finish(message, response))
        need(int.from_bytes(message[-8:], "big") > time.time())
        self.count += 1
        return self.signer._sign(message)


def trial(tmp, exe):
    with ExitStack() as top:
        b = Simulator()
        top.callback(b.close)
        gate = UserGate("approval.test", "https://approval.test")
        gate.enroll_end(b.ask("create", gate.enroll_begin()))
        statement = b"synthetic intent" + rand(32)
        valid = b.ask("get", gate.begin(statement))
        need(gate.finish(statement, valid))
        refused(Rejected, gate.finish, statement, valid)
        gate.begin(statement)
        refused(ValueError, gate.finish, statement, valid)
        changed = b.ask("get", gate.begin(statement))
        refused(Rejected, gate.finish, statement + b"!", changed)
        no_uv = b.ask("noUV", gate.begin(statement))
        flags = websafe_decode(no_uv["response"]["authenticatorData"])[32]
        need(flags & 1 and not flags & 4)
        refused(ValueError, gate.finish, statement, no_uv)
        invalid = b.ask("get", gate.begin(statement))
        signature = bytearray(websafe_decode(invalid["response"]["signature"]))
        signature[-1] ^= 1
        invalid["response"]["signature"] = websafe_encode(bytes(signature))
        refused(ValueError, gate.finish, statement, invalid)
        wrong = UserGate("approval.test", "https://another.test")
        wrong.credential = gate.credential
        wrong_answer = b.ask("get", wrong.begin(statement))
        refused(ValueError, wrong.finish, statement, wrong_answer)
        lab = Lab(tmp, command(exe), top)
        lab.operator = VerifiedIssuer(lab.operator, gate, b)
        pairs = []
        for pair in ("12", "13", "23"):
            with ExitStack() as stack:
                op = Operation(lab, stack)
                op.prepare(pair, 1063)
                op.deliver()
                pairs.append(pair)
        need(lab.operator.count == 3)
        return dict(
            virtual=True,
            hardware_attested=False,
            browser=b.version,
            fido2=version("fido2"),
            complete_releases=pairs,
            checked_permits=lab.operator.count,
            refusals=[
                "replay",
                "old_challenge",
                "changed_intent",
                "no_user_verification",
                "signature",
                "origin",
            ],
        )


if __name__ == "__main__":
    dest = Path(sys.argv[2]).resolve()
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        result = trial(Path(tmp), sys.argv[1])
    with dest.open("x") as f:
        json.dump(result, f, indent=2)
    print(result)
