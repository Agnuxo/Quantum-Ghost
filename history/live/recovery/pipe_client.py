"""Private test transport and custodian client. Francisco Angulo de Lafuente. MIT."""

import base64
import json
from pathlib import Path
import queue
import re
import subprocess
import threading
from dual import H, exact, need, PK, SIG, cutoff


class Denied(Exception):
    """Only an explicit, parsed negative response counts as denial."""


def command(binary, host=None):
    if not host:
        return [str(Path(binary).resolve())]
    need(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", host) is not None)
    need(re.fullmatch(r"/[0-9a-zA-Z_./-]+", binary) is not None)
    return [
        "ssh",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ForwardAgent=no",
        host,
        "systemd-run",
        "--user",
        "--pipe",
        "--quiet",
        "--wait",
        "--collect",
        "-p",
        "NoNewPrivileges=yes",
        "-p",
        "RestrictAddressFamilies=AF_UNIX",
        "-p",
        "ProtectSystem=strict",
        "-p",
        "PrivateTmp=yes",
        "-p",
        "RestrictSUIDSGID=yes",
        "-p",
        "LockPersonality=yes",
        "-p",
        "UMask=0077",
        "-p",
        "LimitCORE=0",
        "-p",
        "RuntimeMaxSec=100s",
        binary,
    ]


class Process:
    def __init__(self, argv):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.answers = queue.Queue()
        self.thread = threading.Thread(target=self._read, daemon=True)
        self.thread.start()

    def _read(self):
        for row in self.p.stdout:
            self.answers.put(row)
        self.answers.put(None)

    def call(self, op, **kw):
        req = {
            "Op": op,
            **{
                k: base64.b64encode(v).decode("ascii") if type(v) is bytes else v
                for k, v in kw.items()
            },
        }
        self.p.stdin.write(json.dumps(req, separators=(",", ":")).encode("ascii") + b"\n")
        self.p.stdin.flush()
        line = self.answers.get(timeout=20)
        if not line:
            raise RuntimeError("Missing custodian reply")
        reply = json.loads(line)
        if reply == {"OK": False, "Data": None}:
            raise Denied(op)
        if reply.get("OK") is not True:
            raise RuntimeError("Invalid response")
        return base64.b64decode(reply["Data"], validate=True)

    def close(self):
        try:
            self.p.stdin.close()
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait(timeout=5)
        finally:
            self.thread.join(1)
            self.p.stdout.close()

    def start(self, r, issuer, policy):
        self.issuer = issuer
        return exact(self.call("start", Role=r, Authority=issuer, Policy=policy), PK)

    def install(self, record, sig):
        need(self.call("install", Enrollment=record.message, Signature=sig) == record.domain)

    def retire(self, e, sig):
        need(self.call("retire", Through=e, Signature=sig) == H(cutoff(self.issuer, e)))

    def approve(self, fields):
        return exact(self.call("approve", **fields), SIG)
