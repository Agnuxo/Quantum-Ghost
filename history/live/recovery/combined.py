"""Combined QGC1 ideal join and targeted negative controls. Francisco Angulo de Lafuente. MIT."""

import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
from symbolic import solve


def run(tool):
    model = Path(__file__).with_name("dual.pv")
    text = model.read_text()
    answers = solve(tool, model)
    if (
        len(answers) != 8
        or not all(a.endswith("is true.") for a in answers[:-1])
        or not answers[-1].endswith("is false.")
    ):
        raise ValueError(answers)
    print("Combined model passes all seven queries and release is reachable", flush=True)
    queries = re.findall(r"^query .*?\.", text, re.S | re.M)
    if len(queries) != 8:
        raise ValueError("Query count")
    changes = [
        ("public_completion", 1, [("in(done,(=a3,", "in(net,(=a3,")]),
        (
            "missing_counter_B",
            2,
            [(f"if verify(fb{i},pub(cb))=(tx,b,hash(sb{i})) then", "") for i in [1, 2]],
        ),
        ("missing_authorization", 3, [("if verify(permit,authority)=(context,decision) then", "")]),
        ("public_only", 4, [("in(decision,=z);", "")]),
        ("leaked_content", 5, [("event content(data);", "event content(data);out(net,key);")]),
    ]
    outcomes = {}
    with tempfile.TemporaryDirectory() as tmp:
        for label, target, edits in changes:
            variant = text
            for i, query in enumerate(queries):
                if i != target:
                    variant = variant.replace(query, "")
            for old, new in edits:
                if variant.count(old) != 1:
                    raise ValueError(label)
                variant = variant.replace(old, new)
            p = Path(tmp) / (label + ".pv")
            p.write_bytes(variant.encode())
            negative = solve(tool, p)
            if len(negative) != 1 or not negative[0].endswith("is false."):
                raise ValueError((label, negative))
            outcomes[label] = negative[0]
            print("Falsified", label, flush=True)
        veto = text.replace("(event consent(z);out(decision,z))", "(0)")
        for q in queries[:-1]:
            veto = veto.replace(q, "")
        p = Path(tmp) / "veto.pv"
        p.write_bytes(veto.encode())
        no = solve(tool, p)
        if len(no) != 1 or not no[0].endswith("is true."):
            raise ValueError(no)
    return dict(
        veto=no[0],
        model_sha256=hashlib.sha256(model.read_bytes()).hexdigest(),
        baseline=answers,
        controls=outcomes,
    )


if __name__ == "__main__":
    with_data = run(sys.argv[1])
    with Path(sys.argv[2]).open("x") as f:
        json.dump(with_data, f, indent=2)
