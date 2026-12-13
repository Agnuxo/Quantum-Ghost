"""Run disposable local research tests. Does not read or publish real inputs. MIT."""

import argparse, sys, os, subprocess
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

HERE = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--proverif", default="proverif")
    parser.add_argument(
        "--long", action="store_true", help="Include both strict 257-release studies"
    )
    parser.add_argument("--checks-only", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    if dest.is_relative_to(HERE):
        raise ValueError("Choose a fresh output directory outside this tree")
    dest.mkdir(parents=True)
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": "",
        "QGF_PYTHON": sys.executable,
    }
    env.pop("QGF_DEPS", None)

    def run(name, cmd, timeout=2400):
        with (dest / (name + ".log")).open("xb") as f:
            p = subprocess.run(
                cmd,
                cwd=HERE,
                env=env,
                stdout=f,
                stderr=subprocess.STDOUT,
                timeout=timeout,
            )
        if p.returncode:
            raise RuntimeError(name + " failed, inspect the matching log")
        print("PASS", name, flush=True)

    def py(label, source, *args):
        run(label, [sys.executable, "-B", source, *args, dest / (label + ".json")])

    for impl in ("performance", "selected"):
        run(impl + "_kat", [sys.executable, "-B", impl + "/vectors.py"])
        run(impl + "_js", ["node", impl + "/vectors.mjs"])
    run("file_node", ["node", "stream/file-vector.mjs"])
    run("baseline", [sys.executable, "-B", "performance/verify.py"])
    if not args.checks_only:
        py("measure", "tests/measure.py")
    if args.long:
        py("strict", "tests/strict_run.py")
        py("strict_selected", "tests/strict_selected.py")
    jobs = [
        ("availability2", "tests/availability.py", "performance"),
        ("availability22", "tests/availability.py", "selected"),
        ("proof", "formal/symbolic.py", args.proverif),
        ("dispatch", "tests/dispatch.py"),
        ("late", "tests/late.py"),
        ("restart", "tests/restart.py"),
        ("views", "tests/views.py"),
        ("sole_performance", "tests/single.py", "performance"),
        ("sole_selected", "tests/single.py", "selected"),
        ("controls", "selected/controls.py"),
        ("files", "tests/files_check.py"),
        ("interop", "selected/exercise.py"),
    ]
    with ThreadPoolExecutor(2) as pool:
        results = [pool.submit(py, *job) for job in reversed(jobs)]
        for r in results:
            r.result()
    print("PASS fresh checks. Large strict run:", args.long, flush=True)


if __name__ == "__main__":
    main()
