"""Adapted from the frozen QGF2.2 symbolic driver. MIT."""

import hashlib, json, re, subprocess, sys, tempfile
from pathlib import Path


def run(tool):
    source = Path(__file__).with_name("release.pv")
    text = source.read_text()

    def solve(path):
        result = subprocess.run(
            [tool, str(path)], capture_output=True, timeout=90, check=True
        )
        return [
            s
            for s in result.stdout.decode(errors="replace").splitlines()
            if s.startswith("RESULT ") and not s.startswith("RESULT (even ")
        ]

    answers = solve(source)
    if len(answers) != 8 or not all(
        a.endswith("is true." if i != 7 else "is false.") for i, a in enumerate(answers)
    ):
        raise ValueError(answers)
    cases = [
        ("no_permit", "if verify(permit,pub(a))=ctx then", ""),
        (
            "wrong_first",
            "if verify(one,pub(b))=ctx then",
            "if verify(one,pub(b))=old then",
        ),
        ("no_second", "if verify(two,pub(c))=ctx then", ""),
        ("no_left", "if l=left(ctx) then", ""),
        ("wrong_right", "if r=right(ctx) then", "if r=right(old) then"),
        ("unchecked_file", "if h(candidate)=h(blob) then", ""),
        ("exposed_key", "out(net,(blob,ctx,", "out(net,(key,blob,ctx,"),
    ]
    qs = re.findall(r"^query .*?\.", text, re.M)
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        for i, (name, old, new) in enumerate(cases):
            if text.count(old) != 1:
                raise ValueError(name)
            model = text.replace(old, new)
            for j, q in enumerate(qs):
                if i != j:
                    model = model.replace(q, "")
            path = Path(tmp) / (name + ".pv")
            path.write_bytes(model.encode())
            r = solve(path)
            if len(r) != 1 or not r[0].endswith("is false."):
                raise ValueError((name, r))
            out[name] = r[0]
    return dict(
        model_sha256=hashlib.sha256(source.read_bytes()).hexdigest(),
        baseline=answers,
        controls=out,
    )


if __name__ == "__main__":
    data = run(sys.argv[1])
    with Path(sys.argv[2]).open("x") as f:
        json.dump(data, f, indent=2)
    print("PASS seven symbolic properties, reachability and seven negative controls")
