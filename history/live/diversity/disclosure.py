"""Run 16 explicitly disclosed ideal-family subsets. MIT. Francisco Angulo de Lafuente."""

from pathlib import Path
import tempfile, itertools, sys, json, hashlib
from composition import solve


def subsets():
    for mask in range(16):
        yield "".join(k for i, k in enumerate("LHXS") if mask & (1 << i))


def run(tool):
    src = Path(__file__).with_name("disclosure.pv").read_bytes()
    leaks = {"L": "ml,lm,lsign", "H": "hqc,hm", "X": "dh,xm", "S": "ssign"}
    results = {}
    with tempfile.TemporaryDirectory() as tmp:
        for subset in subsets():
            s = ",".join(leaks[k] for k in subset)
            text = src.decode().replace(
                "(* DISCLOSURE *)",
                (
                    "out(net,(" + s + "));"
                    if "," in s
                    else "out(net," + s + ");" if s else ""
                ),
            )
            p = Path(tmp) / ("model" + subset + ".pv")
            p.write_bytes(text.encode())
            r = solve(tool, p)
            expected = [
                "is false." if all(c in subset for c in f) else "is true."
                for f in ("LHX", "LHX", "LS")
            ]
            if len(r) != 3 or not all(a.endswith(b) for a, b in zip(r, expected)):
                raise ValueError((subset, r))
            results[subset or "none"] = r
    return {"model_sha256": hashlib.sha256(src).hexdigest(), "results": results}


if __name__ == "__main__":
    with Path(sys.argv[2]).open("x") as out:
        json.dump(run(sys.argv[1]), out, indent=2)
    print("PASS 16 subsets, three queries each")
