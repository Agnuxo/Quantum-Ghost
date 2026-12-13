"""Quantum Ghost Live QGF2 research profile. Francisco Angulo de Lafuente. MIT.
Trusted, serialized host calls only. Credentials and private decisions stay outside the wire API.
"""

from functools import wraps
from threading import Lock
from hashlib import sha256
from secrets import token_bytes as rand
from time import monotonic
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from suite import (
    Session,
    group,
    certificate,
    location,
    SIG,
    PAIRS,
    Identity,
    verify,
    generate,
    encaps,
    decaps,
    combine,
    share,
    object_base,
    object_salt,
)

ROLES = "AB123"
PREFIX = b"QGF2"
MAX = 4092


class Rejected(Exception):
    pass


def need(ok):
    if not ok:
        raise Rejected("Operation refused")


def H(*xs):
    return sha256(b"".join(xs)).digest()


def xor(*xs):
    need(all(len(x) == 32 for x in xs))
    out = bytearray(32)
    for x in xs:
        for i, v in enumerate(x):
            out[i] ^= v
    return bytes(out)


def split(mask, draw=rand):
    p, q, r = (draw(32) for _ in range(3))
    return {"1": p + q, "2": xor(mask, p) + r, "3": xor(mask, q) + xor(mask, r)}


def join(shares):
    need(
        len(shares) == 2 and all(i in "123" and len(b) == 64 for i, b in shares.items())
    )
    a, b = sorted(shares)
    i, j = {"12": (0, 0), "13": (32, 0), "23": (32, 32)}[a + b]
    return xor(shares[a][i : i + 32], shares[b][j : j + 32])


def u32(x):
    return x.to_bytes(4, "big")


def exact(x, n):
    need(type(x) is bytes and len(x) == n)
    return x


def roster(epoch, pins):
    need(type(epoch) is int and 0 < epoch < 2**32 and set(pins) == set(ROLES))
    keys = [exact(k, 2000) for r in ROLES for k in pins[r]]
    need(
        len(keys)
        == len(set(k[:1952] for k in keys))
        == len(set(k[1952:] for k in keys))
        == 10
        and all(len(pins[r]) == 2 for r in ROLES)
    )
    return H(PREFIX, b"/roster", u32(epoch), *keys)


def guard(fn):
    @wraps(fn)
    def call(self, *args, **kw):
        if not self._lock.acquire(False):
            raise Rejected("Operation already in progress")
        try:
            self._live()
            result = fn(self, *args, **kw)
            self._live()
            return result
        except Exception:
            self.abort()
            raise Rejected("Operation refused") from None
        finally:
            self._lock.release()

    return call


class Party:
    def __init__(self, role, key, pins, epoch, tx, policy, clock=monotonic):
        need(role in ROLES and len(role) == 1 and key.public == pins[role][0])
        self._lock = Lock()
        self.identity = key
        self.attachment = None
        self.role = role
        self.pins = {k: tuple(v) for k, v in pins.items()}
        self.tx = exact(tx, 32)
        self.root = roster(epoch, self.pins)
        self.policy = policy
        self.clock = clock
        self.now = clock()
        self.end = self.now + 60
        self.state = "opening"
        self.secret = {}
        self.links = {}
        self.final = None
        for pair in PAIRS:
            if role in pair:
                peer = pair.replace(role, "")
                self.links[peer] = Session(
                    "I" if role == pair[0] else "R",
                    key,
                    pins[peer][0],
                    PREFIX + pair.encode() + self.root + tx,
                )
        self._live()

    def __getstate__(self):
        raise TypeError("Live state cannot be exported")

    def _live(self):
        time = self.clock()
        need(
            self.state != "dead"
            and self.now <= time < self.end
            and self.policy(self.root) is True
        )
        self.now = time

    def abort(self):
        self.state = "dead"
        for value in self.secret.values():
            if isinstance(value, bytearray):
                value[:] = bytes(len(value))
        self.secret.clear()
        self.priv = None
        for link in self.links.values():
            link.abort()

    @guard
    def batch(self, kind, incoming=None):
        need(self.state == "opening")
        names = group(self.role, kind)
        need(incoming is None if kind == 1 else set(incoming) == set(names))
        links = {p: self.links[p.replace(self.role, "")] for p in names}
        drafts = {
            p: (link.offer_draft() if kind == 1 else link.reply_draft(*incoming[p]))
            for p, link in links.items()
        }
        blob = certificate(self.identity, self.role, kind, drafts)
        ref = location(blob)
        frames = {
            p: (link.commit_one(ref) if kind == 1 else link.commit_two(ref))
            for p, link in links.items()
        }
        return frames, blob

    @guard
    def handshake(self, peer, command, *args):
        need(self.state == "opening" and command in ("confirm", "finish", "accept"))
        return getattr(self.links[peer], command)(*args)

    def _aad(self, role):
        return PREFIX + b"/approval" + role.encode() + self.ctx + self.q + self.digest

    def _detach(self, sig):
        need(self.attachment is None)
        key, iv = rand(32), rand(12)
        self.attachment = iv + AESGCM(key).encrypt(
            iv, exact(sig, SIG), self._aad(self.role)
        )
        return location(self.attachment) + key

    def _resolve(self, role, ref, blob):
        exact(ref, 80)
        exact(blob, 28 + SIG)
        need(location(blob) == ref[:48])
        return AESGCM(ref[48:]).decrypt(blob[:12], blob[12:], self._aad(role))

    @guard
    def bind(self, manifest):
        need(self.state == "opening")
        exact(manifest, 224)
        for i, pair in enumerate(PAIRS):
            if self.role in pair:
                need(
                    self.links[pair.replace(self.role, "")].binding
                    == manifest[i * 32 : (i + 1) * 32]
                )
        self.manifest = manifest
        self.ctx = H(PREFIX, b"/scope", self.root, self.tx, manifest)
        self.state = {"A": "offer", "B": "begin"}.get(self.role, "store")

    def _send(self, peer, step, body, final=False):
        return self.links[peer].seal(PREFIX + bytes([step]) + body, final)

    def _read(self, peer, step, packet, n, final=False):
        b, f = self.links[peer].open(packet)
        need(f == final and exact(b, n + 5)[:5] == PREFIX + bytes([step]))
        return b[5:]

    def _ticket(self, r):
        return PREFIX + b"/vote" + r.encode() + self.final

    def _approve(self, approve):
        self._live()
        message = self._ticket(self.role)
        details = dict(
            root=self.root,
            tx=self.tx,
            manifest=self.manifest,
            q=self.q,
            digest=self.digest,
            hashes=self.hashes,
            pair=self.pair,
        )
        signature = approve(message, details)
        self._live()
        verify(self.pins[self.role][1], signature, message)
        return signature

    @guard
    def begin(self):
        need(self.state == "begin")
        self.q = rand(32)
        pub, self.priv = generate()
        self.request = self.q + pub
        self.state = "collect"
        return self._send("A", 0, self.request)

    @guard
    def offer(self, request, data, on_offer):
        need(self.state == "offer" and type(data) is bytes and 1 <= len(data) <= MAX)
        b = self._read("B", 0, request, 5762)
        self.q = b[:32]
        ct, ss = encaps(b[32:])
        base = object_base(self.ctx, b, ct)
        ghost, u, v = rand(32), rand(32), rand(32)
        parts = split(xor(ghost, u, v))
        wu = share("seal", b"A", ss[0], base, u)
        wv = share("seal", b"B", ss[1], base, v)
        wraps = {r: share("seal", r.encode(), ss[2], base, parts[r]) for r in "123"}
        commits = b"".join(H(wraps[r]) for r in "123")
        self.secret["u"] = bytearray(wu)
        salt = object_salt(base, wu, wv, commits)
        key = combine(b"object", salt, ss, ghost)
        nonce = rand(12)
        plain = u32(len(data)) + data + bytes(MAX - len(data))
        envelope = nonce + AESGCM(key).encrypt(nonce, plain, salt)
        offer = ct + wv + commits + envelope
        self.digest = H(offer)
        self._live()
        need(on_offer(dict(root=self.root, tx=self.tx, digest=self.digest)) is True)
        self._live()
        self.state = "sender"
        return {
            "B": self._send("B", 1, offer),
            **{i: self._send(i, 1, self.q + self.digest + wraps[i]) for i in "123"},
        }

    @guard
    def store(self, deposit):
        need(self.state == "store")
        b = self._read("A", 1, deposit, 156)
        self.q, self.digest = b[:32], b[32:64]
        self.secret["c"] = bytearray(rand(32))
        challenge, nonce = rand(32), rand(12)
        self.aad = self.ctx + self.q + self.digest + self.role.encode() + challenge
        ticket = (
            challenge
            + nonce
            + AESGCM(bytes(self.secret["c"])).encrypt(nonce, b[64:], self.aad)
        )
        self.commit = H(ticket)
        self.state = "witness"
        return {
            "A": self._send("A", 2, self.commit, True),
            "B": self._send("B", 2, ticket),
        }

    @guard
    def collect(self, offer, tickets, pair):
        need(self.state == "collect" and set(tickets) == set("123"))
        need(exact(pair, 2) in (b"12", b"13", b"23"))
        self.pair = pair
        body = self._read("A", 1, offer, 14378)
        self.digest = H(body)
        self.ct, self.wv, self.commits, self.envelope = (
            body[:10098],
            body[10098:10158],
            body[10158:10254],
            body[10254:],
        )
        self.tickets = {i: self._read(i, 2, tickets[i], 152) for i in "123"}
        self.hashes = b"".join(H(self.tickets[i]) for i in "123")
        self.final = H(
            PREFIX, b"/release", self.ctx, self.q, self.digest, self.hashes, self.pair
        )
        self.state = "receiver"
        return self._send("A", 3, self.digest + self.hashes + self.pair, True)

    @guard
    def sender(self, challenge, acks, approve):
        need(self.state == "sender" and set(acks) == set("123"))
        hashes = b"".join(self._read(i, 2, acks[i], 32, True) for i in "123")
        challenge = self._read("B", 3, challenge, 130, True)
        need(
            challenge[:128] == self.digest + hashes
            and challenge[128:] in (b"12", b"13", b"23")
        )
        self.pair, self.hashes = challenge[128:], hashes
        self.final = H(
            PREFIX, b"/release", self.ctx, self.q, self.digest, hashes, self.pair
        )
        sig = self._detach(self._approve(approve))
        self.state = "spent"
        result = {
            "B": self._send("B", 4, bytes(self.secret["u"]) + sig, True),
            **{i: self._send(i, 4, hashes + self.pair + sig, True) for i in "123"},
        }
        self.secret.pop("u")[:] = bytes(60)
        return result

    @guard
    def receiver(self, authorization, blob_a, approve):
        need(self.state == "receiver")
        b = self._read("A", 4, authorization, 140, True)
        verify(self.pins["A"][1], self._resolve("A", b[60:], blob_a), self._ticket("A"))
        sig = self._detach(self._approve(approve))
        self.secret["u"] = bytearray(b[:60])
        self.state = "release"
        return {i: self._send(i, 5, self.tickets[i] + sig, True) for i in "123"}

    @guard
    def witness(self, sender, receiver, blob_a, blob_b, approve):
        need(self.state == "witness")
        a = self._read("A", 4, sender, 178, True)
        b = self._read("B", 5, receiver, 232, True)
        j = 32 * (int(self.role) - 1)
        need(H(b[:152]) == a[j : j + 32] == self.commit)
        self.pair, self.hashes = a[96:98], a[:96]
        need(self.pair in (b"12", b"13", b"23") and self.role.encode() in self.pair)
        self.final = H(
            PREFIX, b"/release", self.ctx, self.q, self.digest, self.hashes, self.pair
        )
        for r, ref, blob in zip("AB", (a[98:], b[152:]), (blob_a, blob_b)):
            verify(self.pins[r][1], self._resolve(r, ref, blob), self._ticket(r))
        signature = self._approve(approve)
        key = self.secret.pop("c")
        try:
            share = AESGCM(bytes(key)).decrypt(b[32:44], b[44:152], self.aad)
        finally:
            key[:] = bytes(32)
        self.state = "spent"
        return self._send("B", 6, share + signature, True)

    @guard
    def release(self, grants):
        need(
            self.state == "release"
            and len(grants) == 2
            and set(grants) == set(self.pair.decode())
        )
        shares = {}
        for i, grant in grants.items():
            b = self._read(i, 6, grant, 39065, True)
            verify(self.pins[i][1], b[92:], self._ticket(i))
            j = (int(i) - 1) * 32
            need(H(b[:92]) == self.commits[j : j + 32])
            shares[i] = b[:92]
        ss = decaps(self.priv, self.ct)
        self.priv = None
        base = object_base(self.ctx, self.request, self.ct)
        wu = bytes(self.secret["u"])
        salt = object_salt(base, wu, self.wv, self.commits)
        u = share("open", b"A", ss[0], base, wu)
        v = share("open", b"B", ss[1], base, self.wv)
        c = join(
            {i: share("open", i.encode(), ss[2], base, w) for i, w in shares.items()}
        )
        k = combine(b"object", salt, ss, xor(u, v, c))
        plain = AESGCM(k).decrypt(self.envelope[:12], self.envelope[12:], salt)
        n = int.from_bytes(plain[:4], "big")
        need(1 <= n <= MAX and not any(plain[4 + n :]))
        self.state = "spent"
        for v in self.secret.values():
            v[:] = bytes(len(v))
        self.secret.clear()
        for peer, link in self.links.items():
            if link.state != "closed":
                link.abort()
        return plain[4 : 4 + n]
