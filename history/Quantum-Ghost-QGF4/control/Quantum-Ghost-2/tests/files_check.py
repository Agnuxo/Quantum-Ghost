"""QGF2.1 file checks, public vectors and controlled invalid specimens. MIT."""

from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha384
import sys, json, subprocess
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from cryptography.exceptions import InvalidTag

root = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(root / "stream"), str(root / "performance")]
from files import require, stage, fingerprint
from atomic_file import seal, restore, cipher, PAGE, FRAME, HEADER, resume
from enrolled import Lab
from strict import transfer
from parties import Rejected


def fail(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except (Rejected, InvalidTag, FileExistsError, ValueError):
        return
    raise AssertionError("Unexpected success")


def generate(vpath):
    cases = []
    with TemporaryDirectory() as t:
        p = Path(t)
        for i, k in enumerate((b"QGF2", b"QG22")):
            src = p / "src"
            src.write_bytes(bytes(range(251)) * 17 + b"test")
            path = p / str(i)
            desc = seal(src, path, k)
            cases.append(
                dict(
                    profile=k.decode(),
                    file=path.read_bytes().hex(),
                    desc=desc.hex(),
                    digest=fingerprint(src).hex(),
                )
            )
    with vpath.open("x") as f:
        json.dump(cases, f, indent=2)


def test(p, vpath):
    def edit(x, pos):
        return x[:pos] + bytes([x[pos] ^ 1]) + x[pos + 1 :]

    def decode(h):
        return bytes.fromhex(h)

    pub = json.loads(vpath.read_bytes())
    node = subprocess.check_output(
        ["node", root / "stream/file-vector.mjs", vpath, "roundtrip"], timeout=45
    ).splitlines()
    require(len(pub) == len(node) == 2)
    for i, example in enumerate(pub):
        for j, v in enumerate((example, json.loads(node[i]))):
            t = p / "exchange"
            t.write_bytes(decode(v["file"]))
            target = p / f"out{i}-{j}"
            restore(
                t,
                target,
                decode(v["desc"]),
                example["profile"].encode(),
                decode(example["digest"]),
            )
            require(target.read_bytes() == bytes(range(251)) * 17 + b"test")
    src = p / "source"
    lengths = [1, 4091, 4092, 4093, 8184, 8185, 100000]
    for n in lengths:
        src.write_bytes((bytes(range(256)) * ((n + 255) // 256))[:n])
        path = p / str(n)
        desc = seal(src, path, b"QG22")
        restore(path, p / f"ok{n}", desc, b"QG22", fingerprint(src))
        require(fingerprint(p / f"ok{n}") == fingerprint(src))
    src.write_bytes(b"")
    fail(seal, src, p / "empty", b"QG22")
    src.write_bytes(b"a" * (PAGE * 2 + 19))
    h = fingerprint(src)
    path = p / "wire"
    d = seal(src, path, b"QG22")
    wrong = seal(src, p / "other", b"QG22")
    require(wrong != d)
    wire = path.read_bytes()
    target = p / "no-output"
    negative = []

    def refuse(label, raw=wire, desc=d, profile=b"QG22", expected=h):
        t = p / "bad"
        t.write_bytes(raw)
        fail(restore, t, target, desc, profile, expected)
        require(not target.exists() and not list(p.glob(".qg-stage-*")))
        negative.append(label)

    refuse("truncated", wire[:-1])
    refuse("extension", wire + b"x")
    refuse("wrong profile", profile=b"QGF2")
    refuse("wrong expected", expected=bytes(48))
    refuse("wrong descriptor", desc=wrong)
    for pos in (0, 4, 27, 42, 45, 51, 52, 84, 133, 179):
        refuse("descriptor " + str(pos), desc=edit(d, pos))
    for pos in (0, 4, 43, 44, FRAME + 44, len(wire) - 1):
        refuse("wire " + str(pos), edit(wire, pos))
    a = wire[HEADER : HEADER + FRAME]
    b = wire[HEADER + FRAME : HEADER + FRAME * 2]
    c = wire[HEADER + FRAME * 2 :]
    for label, record in (
        ("order", b + a + c),
        ("duplicate", a + a + c),
        ("splice", a + b + (p / "other").read_bytes()[-FRAME:]),
    ):
        altered = wire[:HEADER] + record
        refuse(label, altered, d[:84] + sha384(altered).digest() + h)
    # Even with an otherwise valid tag and updated ciphertext hash the padding must be zero.
    key, iv, ad = cipher(d[52:84], d[:HEADER], 2)
    mal = wire[:-FRAME] + key.encrypt(iv, b"a" * 19 + b"!" * (PAGE - 19), ad)
    refuse("authenticated nonzero padding", mal, d[:84] + sha384(mal).digest() + h)
    part = p / "partial"
    require(not resume(path, part, len(wire), d[84:132], limit=4777))
    require(resume(path, part, len(wire), d[84:132]))
    restore(part, p / "finished", d, b"QG22", h)
    require(fingerprint(p / "finished") == h)
    part.write_bytes(edit(wire, 100)[:1000])
    fail(resume, path, part, len(wire), d[84:132])
    fail(resume, path, part, len(wire) + FRAME, d[84:132])
    guard = p / "existing"
    guard.write_bytes(b"keep")
    fail(restore, path, guard, d, b"QG22", h)
    require(guard.read_bytes() == b"keep")
    # Simultaneous publications must never replace a complete result.
    sync = Barrier(2)

    def commit(n):
        try:
            with stage(p / "race") as f:
                f.write(bytes([n]) * 512)
                sync.wait(10)
            return n
        except FileExistsError:
            return 0

    with ThreadPoolExecutor(2) as pool:
        wins = list(pool.map(commit, (3, 4)))
    require(
        sum(bool(v) for v in wins) == 1
        and (p / "race").read_bytes() == bytes([sum(wins)]) * 512
    )
    with ExitStack() as stack:
        lab = Lab(p, stack)
        decisions = []

        def test_consent(i, *args):
            require(not target.exists())
            decisions.append(i)
            return i == 0

        fail(transfer, lab, src, target, test_consent, h)
        require(
            not target.exists()
            and decisions == [0, 1]
            and not list(p.glob(".qg-stage-*"))
        )
        fail(transfer, lab, src, target, test_consent, bytes(48))
        require(decisions == [0, 1])

        mutated_calls = []

        def mutate(i, *args):
            mutated_calls.append(i)
            if i == 0:
                with src.open("r+b") as mutable:
                    mutable.seek(PAGE + 1)
                    mutable.write(b"x")
            return True

        fail(transfer, lab, src, target, mutate, h)
        require(not target.exists() and mutated_calls == [0])
    return dict(
        pages=lengths,
        rejections=negative,
        roundtrips=4,
        strict_consent=decisions,
        atomic_publishers=1,
        resume_bytes=4777,
        resume_corruption="refused",
        empty="refused",
        existing_target="preserved",
        source_change="refused",
        source_change_callbacks=mutated_calls,
    )


if __name__ == "__main__":
    path = root / "stream/file-vector.json"
    if sys.argv[1] == "--create":
        generate(path)
    else:
        with TemporaryDirectory() as t:
            report = test(Path(t), path)
        with open(sys.argv[1], "x") as f:
            json.dump(report, f, indent=2)
        print("PASS file", len(report["rejections"]))
