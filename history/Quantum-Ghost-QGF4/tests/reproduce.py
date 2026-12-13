"""Run in an isolated CPython environment. Always create a separate output directory. MIT."""

import argparse, sys, subprocess, os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--proverif", default="proverif")
    p.add_argument(
        "--long",
        action="store_true",
        help="Include 257 full approvals for one 1 MiB file",
    )
    p.add_argument(
        "--storage", action="store_true", help="Also time both SQLite configurations"
    )
    p.add_argument(
        "--parent",
        action="store_true",
        help="Run all QGF2 functional tests and audit their outputs",
    )
    args = p.parse_args()
    dest = args.out.resolve()
    if dest.is_relative_to(ROOT):
        raise ValueError("Choose a fresh path outside the source tree")
    dest.mkdir(parents=True)
    env = {
        **os.environ,
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONPATH": "",
        "QGF_PYTHON": sys.executable,
    }
    env.pop("QGF_DEPS", None)
    exe = [sys.executable, "-B"]

    def run(label, cmd, folder=ROOT):
        with (dest / (label + ".log")).open("xb") as f:
            r = subprocess.run(
                cmd,
                cwd=folder,
                env=env,
                stdout=f,
                stderr=subprocess.STDOUT,
                timeout=7200,
            )
        if r.returncode:
            raise RuntimeError("Inspect " + label + ".log")
        print("PASS", label, flush=True)

    run("host_python", exe + ["vectors/check.py"])
    run("host_node", ["node", "vectors/check.mjs"])
    run("proof", exe + ["formal/symbolic.py", args.proverif, dest / "proof.json"])
    run("state", exe + ["formal/state.py", dest / "state.json"])
    run("accounting", exe + ["tests/accounting.py", dest / "accounting.json"])
    run("scope", exe + ["tests/scope.py", dest / "scope.json"])
    run("residual", exe + ["tests/residual.py", dest / "residual.json"])
    run("late", exe + ["tests/late.py", dest / "late.json"])
    run("boundary", exe + ["tests/boundary.py", dest / "boundary.json"])
    run("checks", exe + ["tests/checks.py", dest / "checks.json"])
    run(
        "storage",
        exe
        + ["tests/storage.py", dest / "storage.json"]
        + (["--measure"] if args.storage else []),
    )
    run("timing", exe + ["tests/measure.py", dest] + (["--long"] if args.long else []))
    if args.parent:
        base = ROOT / "control" / "Quantum-Ghost-2"
        run(
            "parent",
            exe
            + [
                "tests/reproduce.py",
                "--out",
                dest / "inherited",
                "--checks-only",
                "--proverif",
                args.proverif,
            ],
            base,
        )
        run("inherited_check", exe + ["verify.py", "--fresh", dest / "inherited"], base)


if __name__ == "__main__":
    main()
