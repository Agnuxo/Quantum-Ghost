"""Synthetic, disposable all-disclosure and enrollment controls. MIT. Francisco Angulo de Lafuente."""

import itertools, json, tempfile, sys, time
from pathlib import Path
from contextlib import ExitStack
from dataclasses import replace
from unittest.mock import patch
from cryptography.exceptions import InvalidTag, InvalidSignature
import pqcrypto
import parties, suite
from enrolled import Lab, Operation
from parties import need, Rejected, H, ROLES, rand, split, join, xor, Party, Identity
from policy import Enrollment, Stream, cutoff, permit
from suite import (
    share,
    combine,
    object_base,
    object_salt,
    AESGCM,
    h,
    SUITE,
    mldsa,
    verify,
    slh,
)


def subsets():
    for mask in range(16):
        yield "".join(k for i, k in enumerate("LHXS") if mask & (1 << i))


def flip(x):
    return bytes([x[0] ^ 1]) + x[1:]


def refused(fn, *args):
    try:
        fn(*args)
    except (
        Rejected,
        ValueError,
        InvalidSignature,
        InvalidTag,
        pqcrypto.InvalidSignatureError,
    ):
        return True
    raise AssertionError("Unexpected success")


def yes(*args):
    return True


def leakage(lab):
    # Instrument only synthetic test inputs and complete outputs to the intended recipient.
    exchanges = {}
    flights = []
    sent = {}
    real = suite.encaps
    send = Party._send
    handshake = Party.handshake

    def track(pk):
        ct, ss = real(pk)
        exchanges[pk] = ss
        return ct, ss

    def log(p, peer, step, body, final=False):
        frame = send(p, peer, step, body, final)
        sent[p.role, peer, step] = (body, frame)
        return frame

    with ExitStack() as st:
        op = Operation(lab, st, seats="12", intent=rand(32))
        for obj, name, fn in [
            (suite, "encaps", track),
            (parties, "encaps", track),
            (Party, "_send", log),
        ]:
            st.enter_context(patch.object(obj, name, fn))
        op.prepare(1063, consent=yes)
        op.deliver()
        req, record = sent["B", "A", 0]
        body = sent["A", "B", 1][0]
        wu = sent["A", "B", 4][0][:60]
        ct, v, commits, box = (
            body[:10098],
            body[10098:10158],
            body[10158:10222],
            body[10222:],
        )
        ws = {i: sent[i, "B", 6][0][:92] for i in "12"}
        flights = op.flights["AB"]
        need(len(exchanges) == 6 and len(flights) == 4)
        base = object_base(op.roles["B"].ctx, req, ct)
        salt = object_salt(base, wu, v, commits)
        full = exchanges[req[32:]]
        t = h(SUITE, b"/traffic", *flights)
        need(record[5:53] == t)

        def decrypt(ss):
            u0 = share("open", b"A", ss[0], base, wu)
            v0 = share("open", b"B", ss[1], base, v)
            c0 = join(
                {i: share("open", i.encode(), ss[2], base, w) for i, w in ws.items()}
            )
            return xor(u0, v0, c0)

        g = decrypt(full)

        def recover(ss, ghost, ad=salt):
            key = combine(b"object", ad, ss, ghost)
            return AESGCM(key).decrypt(box[:12], box[12:], ad)[4 : 4 + len(op.data)]

        def read(ss):
            import hmac

            chain = combine(b"record/R", t, ss)
            key = hmac.digest(chain, b"QG22/key", "sha384")[:32]
            return AESGCM(key).decrypt(bytes(12), record[62:], record[:62])[5:]

        need(
            recover(full, g) == op.data and read(exchanges[flights[0][133:-48]]) == req
        )
        # Expose an actual co-signer or primary for a different test decision.
        signer = Identity.generate()
        msg = b"QG22/voteA" + rand(32)
        other = Identity.generate()
        rows = []
        for subset in subsets():

            def grant(source):
                return tuple(
                    val if family in subset else bytes(32)
                    for family, val in zip("LHX", source)
                )

            ss = grant(full)
            disclosed = []
            for i, (r, b) in enumerate(
                [(b"A", wu), (b"B", v), (b"1", ws["1"]), (b"2", ws["2"])]
            ):
                j = min(i, 2)
                if "LHX"[j] in subset:
                    share("open", r, ss[j], base, b)
                    disclosed.append(r.decode())
                else:
                    refused(share, "open", r, ss[j], base, b)
            allkem = set("LHX") <= set(subset)
            if allkem:
                need(
                    recover(ss, decrypt(ss)) == op.data
                    and read(grant(exchanges[flights[0][133:-48]])) == req
                )
            else:
                refused(decrypt, ss)
                # Additional conservative test. Even disclose G, then substitute zero for every missing KEM.
                refused(recover, ss, g)
                refused(read, grant(exchanges[flights[0][133:-48]]))
            first = (signer if "L" in subset else other).primary.sign(msg)
            counter = slh.sign(
                (signer if "S" in subset else other).second,
                b"QG22/second" + h(msg, first),
            )
            forged = set("LS") <= set(subset)
            if forged:
                verify(signer.public, first + counter, msg)
            else:
                refused(verify, signer.public, first + counter, msg)
            rows.append(
                dict(
                    loss=subset or "none",
                    opened=disclosed,
                    record=allkem,
                    object=allkem,
                    dual_signature=forged,
                )
            )
        for i in range(3):
            missing = list(full)
            missing[i] = b""
            refused(combine, b"object", salt, missing, g)
            refused(combine, b"record/R", t, missing)
        refused(recover, full, flip(g))
        refused(recover, full, g, flip(salt))
        refused(recover, full[::-1], g)
        return rows


def coalitions():
    # Exact per-bit row-span test by enumerating the 64 possible inputs.
    # U,V,C and three masks. Strong model gives U,V and raw witness contributions where held.
    views = {}
    maskdraw = lambda v: bytes([v]) * 32
    for bits in itertools.product(range(2), repeat=6):
        u, v, c, *pads = bits
        it = iter(pads)
        s = split(maskdraw(c), lambda n: maskdraw(next(it)))
        party = {"A": bytes([u]), "B": bytes([v]), **s}
        for mask in range(16):
            subset = "".join(k for i, k in enumerate(ROLES) if mask & (1 << i))
            obs = b"".join(party[k] for k in subset)
            counts = views.setdefault(subset, {}).setdefault(obs, [0, 0])
            counts[u ^ v ^ c] += 1
    rows = {}
    for subset, v in views.items():
        enough = "A" in subset and "B" in subset and len(subset) >= 4
        need(all((min(t) == 0 if enough else t[0] == t[1]) for t in v.values()))
        rows[subset or "none"] = dict(views=len(v), determines_G=enough)
    return rows


def controls(lab):
    results = {}

    def bad(name, fn, *args):
        need(name not in results)
        results[name] = refused(fn, *args)

    with ExitStack() as st:
        op = Operation(lab, st, seats="12", intent=rand(32))
        op.prepare(consent=yes)
        req = op.request("A")
        # A true local clone signs the exact decision under the enrolled lattice key.
        key = op.primary["A"]
        clone = mldsa.MLDSA65PrivateKey.from_seed_bytes(key.private_bytes_raw()[:32])
        m = b"QG22/voteA" + op.z
        primary = clone.sign(m)
        key.public_key().verify(primary, m)
        for name in (
            "Nonce",
            "Manifest",
            "Challenge",
            "Digest",
            "Hashes",
            "Pair",
            "Limit",
            "Primary",
            "Signature",
        ):
            x = req[name]
            value = b"13" if name == "Pair" else x - 1 if name == "Limit" else flip(x)
            bad("alter_" + name, lambda: op.services["A"].sign(**{**req, name: value}))
        bad(
            "copy_without_permit",
            lambda: op.services["A"].sign(
                **{**req, "Primary": primary, "Signature": bytes(38973)}
            ),
        )
        expired = int(time.time()) - 1
        sig = lab.operator._sign(permit(op.e.domain, op.roles["A"].tx, op.z, expired))
        bad(
            "expired_permit",
            lambda: op.services["A"].sign(
                **{**req, "Limit": expired, "Signature": sig}
            ),
        )
        bad(
            "wrong_primary",
            lambda: op.services["A"].sign(**op.request("A", op.primary["B"])),
        )
        bad("unselected", lambda: Operation(lab, st, seats="11", intent=rand(32)))
        e = op.e
        db = lab.db["A"]
        bad("roster_replay", db.install, e, op.sig)
        bad("tampered_roster", db.install, replace(e, epoch=e.epoch + 1), op.sig)
        old = e.keys
        fresh = tuple(Identity.generate().public for _ in old)
        for i in range(len(old)):
            for cut in (0, 1):
                one = (
                    old[i][:1952] + fresh[i][1952:]
                    if not cut
                    else fresh[i][:1952] + old[i][1952:]
                )
                changed = replace(
                    e, epoch=e.epoch + 1, keys=fresh[:i] + (one,) + fresh[i + 1 :]
                )
                bad("reuse_%d_%d" % (i, cut), db.install, changed, lab.sign(changed))
        bad(
            "alias_keys",
            lambda: replace(e, keys=(old[1][:1952] + old[0][1952:],) + old[1:]),
        )
        values = op.sender()
        decisions = op.receiver(values)
        grants = op.grants(values, decisions)
        for r in "AB12":
            bad("approval_replay_" + r, lambda: op.services[r].sign(**op.requests[r]))
        notice = lab.issuer._sign(cutoff(e.issuer, e.epoch))
        bad("alter_cutoff", lab.db["B"].retire, e.epoch, flip(notice))
        lab.db["B"].retire(e.epoch, notice)
        bad("retire_after_grants", op.roles["B"].release, grants)
        lab.reopen()
        bad("restart_rollback", lab.db["B"].install, e, op.sig)
    with ExitStack() as st:
        op = Operation(lab, st, seats="12", intent=rand(32))
        op.prepare(consent=yes)

        def during(m, d):
            value = op.vote("A")(m, d)
            lab.db["A"].retire(
                op.e.epoch, lab.issuer._sign(cutoff(op.e.issuer, op.e.epoch))
            )
            return value

        bad("cutoff_during_callback", op.roles["A"].sender, op.proof, op.acks, during)
    with ExitStack() as st:
        op = Operation(lab, st, seats="12", intent=rand(32))
        bad("no_consent", lambda: op.prepare(consent=lambda *a: False))
    with ExitStack() as st:
        op = Operation(lab, st, seats="12", intent=rand(32))
        op.prepare(consent=yes)
        bad(
            "old_permit",
            lambda: op.services["A"].sign(
                **{**op.request("A"), "Signature": req["Signature"]}
            ),
        )
        op.deliver()
        bad("identical_grants", op.roles["B"].release, op.grant_fixture)
    sid = rand(32)
    s = Stream(sid, 2)
    nonce = s.start()
    bad("truncation", s.finish)
    bad("skipped_commit", s.start)
    bad("changed_stream", s.commit, Stream(rand(32), 2).start(), rand(32))
    bad("changed_count", s.commit, Stream(sid, 3).start(), rand(32))
    s.commit(nonce, rand(32))
    next_nonce = s.start()
    bad("reordered", s.commit, nonce, rand(32))
    s.commit(next_nonce, rand(32))
    s.finish()
    bad("extension", s.start)
    return results


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as st:
        lab = Lab(Path(tmp), st)
        rows = leakage(lab)
        co = coalitions()
        print("PASS disclosure and coalition checks", flush=True)
        denials = controls(lab)
        from hashlib import sha384

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "stream"))
        from strict import transfer

        data = rand(9201)
        src = Path(tmp) / "source"
        target = Path(tmp) / "result"
        src.write_bytes(data)

        def selected(owner, stack, nonce):
            return Operation(
                owner, stack, nonce, seats="13", intent=H(b"QG22/stream", nonce)
            )

        frames = transfer(
            lab, src, target, yes, sha384(data).digest(), selected=selected
        )
        need(target.read_bytes() == data and frames["pages"] == 3)
        report = dict(
            loss=rows,
            coalitions=co,
            denied=denials,
            stream=frames,
            stream_digest=H(data).hex(),
        )
    with Path(sys.argv[1]).open("x") as out:
        json.dump(report, out, indent=2)
    print("PASS", len(denials), "denials, stream recovered")
