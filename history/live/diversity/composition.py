"""Combined QGF1 ideal join and targeted negative controls. Francisco Angulo de Lafuente. MIT."""

import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile
import subprocess
from concurrent.futures import ThreadPoolExecutor


def solve(tool, path):
    p = subprocess.run([tool, str(path)], capture_output=True, timeout=600, check=True)
    return [
        s
        for s in p.stdout.decode(errors="replace").splitlines()
        if s.startswith("RESULT ") and not s.startswith("RESULT (even ")
    ]


def run(tool, model_name):
    with ThreadPoolExecutor(max_workers=4) as pool:
        return execute(tool, pool, model_name)


def execute(tool, pool, model_name):
    model = Path(__file__).with_name(model_name)
    text = model.read_text()
    answers_f = pool.submit(solve, tool, model)
    jobs = {}

    def baseline():
        answers = answers_f.result()
        if (
            len(answers) != 8
            or not all(a.endswith("is true.") for a in answers[:-1])
            or not answers[-1].endswith("is false.")
        ):
            raise ValueError(answers)
        print(
            "Combined model passes all seven queries and release is reachable",
            flush=True,
        )
        return answers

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
        (
            "missing_authorization",
            3,
            [("if verify(permit,authority)=(context,decision) then", "")],
        ),
        ("public_only", 4, [("in(decision,=z);", "")]),
        (
            "leaked_content",
            5,
            [("event content(data);", "event content(data);out(net,key);")],
        ),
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
            jobs[label] = pool.submit(solve, tool, p)
        veto = text.replace("(event consent(z);out(decision,z))", "(0)")
        for q in queries[:-1]:
            veto = veto.replace(q, "")
        p = Path(tmp) / "veto.pv"
        p.write_bytes(veto.encode())
        no_f = pool.submit(solve, tool, p)
        answers = baseline()
        for label, job in jobs.items():
            negative = job.result()
            if len(negative) != 1 or not negative[0].endswith("is false."):
                raise ValueError((label, negative))
            outcomes[label] = negative[0]
            print("Falsified", label, flush=True)
        no = no_f.result()
        if len(no) != 1 or not no[0].endswith("is true."):
            raise ValueError(no)
    return dict(
        veto=no[0],
        model_sha256=hashlib.sha256(model.read_bytes()).hexdigest(),
        baseline=answers,
        controls=outcomes,
    )


if __name__ == "__main__":
    if sys.argv[2:-1] not in ([], ["--separate"]):
        raise SystemExit("composition.py TOOL [--separate] OUTPUT")
    with_data = run(sys.argv[1], "separate.pv" if sys.argv[2:-1] else "tuple.pv")
    with Path(sys.argv[-1]).open("x") as f:
        json.dump(with_data, f, indent=2)
