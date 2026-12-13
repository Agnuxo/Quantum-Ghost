"""Run the composed model and targeted counterfactuals. MIT. Francisco Angulo de Lafuente."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def solve(tool, path):
    proc = subprocess.run([tool, str(path)], capture_output=True, timeout=300, check=True)
    return [s for s in proc.stdout.decode(errors="replace").splitlines() if s.startswith("RESULT ")]


def run(tool):
    model = Path(__file__).with_name("composed.pv").read_bytes()
    source = model.decode()
    original = solve(tool, Path(__file__).with_name("composed.pv"))
    if (
        len(original) != 6
        or not all(s.endswith("is true.") for s in original[:-1])
        or not original[-1].endswith("is false.")
    ):
        raise ValueError(original)
    mutations = [
        ("omit_final_mac", 0, [("in(net,=mac((four,t,m3),s));", "in(net,unchecked:bitstring);")]),
        ("accept_public_a3_completion", 1, [("in(done,(=a3,", "in(net,(=a3,")]),
        ("omit_receiver_checks", 2, [(f"if verify(sb{i},pub(kb))=(b,z) then", "") for i in (1, 2)]),
        ("expose_content_key", 3, [("event content(data);", "event content(data); out(net,key);")]),
        ("expose_wrapping_key", 4, [("event wrapping(c2);", "event wrapping(c2); out(net,c2);")]),
    ]
    blocks = re.findall(r"^query .*?\.", source, re.S | re.M)
    if len(blocks) != 6:
        raise ValueError("Unexpected model queries")
    controls = {}
    with tempfile.TemporaryDirectory() as work:
        for name, target, changes in mutations:
            weak = source
            for i, block in enumerate(blocks):
                if i != target:
                    weak = weak.replace(block, "")
            for old, new in changes:
                if weak.count(old) != 1:
                    raise ValueError(name)
                weak = weak.replace(old, new)
            path = Path(work) / (name + ".pv")
            path.write_bytes(weak.encode())
            answers = solve(tool, path)
            if (
                not answers
                or not answers[0].endswith("is false.")
                or any(
                    not (s.startswith("RESULT (even ") and s.endswith("is false.)"))
                    for s in answers[1:]
                )
            ):
                raise ValueError((name, answers))
            controls[name] = answers
            print("Falsified", name, flush=True)
    return dict(
        model_sha256=hashlib.sha256(model).hexdigest(), baseline=original, mutations=controls
    )


if __name__ == "__main__":
    results = run(sys.argv[1])
    with Path(sys.argv[2]).open("x") as out:
        json.dump(results, out, indent=2)
