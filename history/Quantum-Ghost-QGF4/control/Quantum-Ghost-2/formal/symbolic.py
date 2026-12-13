"""Bounded QGF2.1 and QGF2.2 checks. MIT. Francisco Angulo de Lafuente."""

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
    if len(answers) != 6 or not all(
        a.endswith("is true." if i != 5 else "is false.") for i, a in enumerate(answers)
    ):
        raise ValueError(answers)
    cases = [
        ("no_permit", 0, "if verify(permit,pub(a))=ctx then", ""),
        (
            "wrong_first",
            1,
            "if verify(one,pub(b))=ctx then",
            "if verify(one,pub(b))=old then",
        ),
        ("no_second", 2, "if verify(two,pub(c))=ctx then", ""),
        ("unchecked_file", 3, "if h(candidate)=h(blob) then", ""),
        ("exposed_object_key", 4, "out(net,(blob,ctx,", "out(net,(key,blob,ctx,"),
    ]
    qs = re.findall(r"^query .*?\.", text, re.M)
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name, i, old, new in cases:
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
    print("PASS five properties, reachability and five controls")
