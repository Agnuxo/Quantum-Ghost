"""Check the QGC1 layer with exposed active primary keys. Francisco Angulo de Lafuente. MIT."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def solve(tool, path):
    p = subprocess.run([tool, str(path)], capture_output=True, timeout=180, check=True)
    return [
        s
        for s in p.stdout.decode(errors="replace").splitlines()
        if s.startswith("RESULT ") and not s.startswith("RESULT (even ")
    ]


def run(tool, model):
    src = model.read_bytes()
    source = src.decode()
    original = solve(tool, model)
    if (
        len(original) != 6
        or not all(s.endswith("is true.") for s in original[:-1])
        or not original[-1].endswith("is false.")
    ):
        raise ValueError(original)
    mutations = [
        (
            "omit_counter_A",
            0,
            [(f"if verify(fa{i},pub(ca))=(tx,a,hash(sa{i})) then", "") for i in (1, 2)],
        ),
        (
            "omit_counter_B",
            0,
            [(f"if verify(fb{i},pub(cb))=(tx,b,hash(sb{i})) then", "") for i in (1, 2)],
        ),
        ("omit_counter_1", 0, [("if verify(f1,pub(cw1))=(tx,w1,hash(v1)) then", "")]),
        ("omit_counter_2", 0, [("if verify(f2,pub(cw2))=(tx,w2,hash(v2)) then", "")]),
        ("omit_permit", 1, [("if verify(permit,authority)=(context,decision) then", "")]),
        ("also_expose_second_B", 0, [("out(net,(ka,kb,k1,k2,", "out(net,(cb,ka,kb,k1,k2,")]),
        ("expose_policy", 1, [("out(net,(ka,kb,k1,k2,", "out(net,(policy,ka,kb,k1,k2,")]),
        ("omit_private_decision", 2, [("in(decision,=z);", "")]),
        ("expose_content_key", 3, [("event content(data);", "event content(data);out(net,key);")]),
        ("expose_wrapping_key", 4, [("event wrapping(c2);", "event wrapping(c2);out(net,c2);")]),
    ]
    blocks = re.findall(r"^query .*?\.", source, re.S | re.M)
    if len(blocks) != len(original):
        raise ValueError("Unexpected query list")
    controls = {}
    with tempfile.TemporaryDirectory() as work:
        for label, target, changes in mutations:
            weak = source
            for i, b in enumerate(blocks):
                if i != target:
                    weak = weak.replace(b, "")
            for old, new in changes:
                if weak.count(old) != 1:
                    raise ValueError(label)
                weak = weak.replace(old, new)
            p = Path(work) / (label + ".pv")
            p.write_bytes(weak.encode())
            answers = solve(tool, p)
            if len(answers) != 1 or not answers[0].endswith("is false."):
                raise ValueError((label, answers))
            controls[label] = answers[0]
            print("Falsified", label, flush=True)
        veto = source.replace("(event consent(z);out(decision,z))", "(0)")
        for b in blocks[:-1]:
            veto = veto.replace(b, "")
        p = Path(work) / "veto.pv"
        p.write_bytes(veto.encode())
        no = solve(tool, p)
        if len(no) != 1 or not no[0].endswith("is true."):
            raise ValueError(no)
    return dict(
        veto=no[0],
        model_sha256=hashlib.sha256(src).hexdigest(),
        baseline=original,
        controls=controls,
    )


if __name__ == "__main__":
    result = run(sys.argv[1], Path(__file__).with_name("approval.pv"))
    with Path(sys.argv[2]).open("x") as f:
        json.dump(result, f, indent=2)
