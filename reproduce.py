"""Reproduce the complete final profile in fresh, disposable fixtures. MIT."""

import sys, os, subprocess, argparse
from pathlib import Path
from audit import audit

root = Path(__file__).resolve().parent


def run():
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--proverif", required=True, type=Path)
    args = p.parse_args()
    dest = args.out.resolve()
    pv = args.proverif.resolve(strict=True)
    if dest.is_relative_to(root):
        raise ValueError("Use a new results directory outside the repository")
    dest.mkdir(parents=True)
    env = {
        **os.environ,
        "QGF_PYTHON": sys.executable,
        "PYTHONPATH": "",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    for k in ("QGF_DEPS", "NODE_PATH"):
        env.pop(k, None)
    for key, cmd in {
        "proof": ["symbolic.py", pv],
        "objects": ["vectors.py"],
        "adverse": ["adverse.py"],
        "controls": ["controls.py"],
        "interop": ["exercise.py"],
        "benchmark": ["benchmark.py"],
    }.items():
        print("BEGIN", key, flush=True)
        with (dest / (key + ".log")).open("xb") as f:
            cmd = [sys.executable, "-B", *cmd, dest / (key + ".json")]
            result = subprocess.run(
                cmd,
                cwd=root / "protocol",
                stdout=f,
                stderr=subprocess.STDOUT,
                timeout=3600,
                env=env,
            )
        if result.returncode:
            raise RuntimeError("See " + key + ".log")
        print("PASS", key, flush=True)
    audit(dest)


if __name__ == "__main__":
    run()
