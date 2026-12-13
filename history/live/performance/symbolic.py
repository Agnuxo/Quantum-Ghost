"""QGF2 symbolic controls. MIT. Francisco Angulo de Lafuente."""

import hashlib, json, re, subprocess, sys, tempfile
from pathlib import Path


def run(tool):
    source = Path(__file__).with_name("references.pv")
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
    if len(answers) != 4 or not all(
        a.endswith("is true." if i != 3 else "is false.") for i, a in enumerate(answers)
    ):
        raise ValueError(answers)
    cases = [
        (
            "forged_primary",
            0,
            " if verify(s,pub(b))=(second,digest(((flight,l,r),p))) then",
            "",
        ),
        ("missing_member", 0, " if l=digest((pair,body)) then", ""),
        ("unchecked_reference", 1, " if digest(blob2)=id then", ""),
        ("published_key", 2, "out(net,(packet,blob))", "out(net,(packet,blob,k))"),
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
    print("PASS reference lemmas, reachability and four controls")
