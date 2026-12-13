"""Prove the offline audit rejects selected synthetic record errors. MIT."""

from pathlib import Path
from tempfile import TemporaryDirectory
import contextlib
import io
import json
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify as v


def exercise():
    cases = (
        (
            "proof",
            ["baseline", 0],
            "RESULT not attacker(file[]) is true.",
            "symbolic proof and weakening controls",
        ),
        (
            "proof",
            ["controls", "no_second"],
            "RESULT not attacker(file[]) is false.",
            "symbolic proof and weakening controls",
        ),
        ("checks", ["snapshots", "left", "second_output"], True, "rollback boundary"),
        ("checks", ["faults", 0, "published"], True, "fault outcome "),
        ("checks", ["replace_pairs", 2, "fresh"], False, "replacement"),
        ("timing", ["blocks", 0, "QGF4", "control"], 0, "timing or byte accounting"),
        ("timing", ["summary", "interval_ms", 0], -1000000000, "bootstrap"),
        ("strict", ["signers"], 1027, "long run coverage"),
        ("strict", ["sha384"], "0" * 96, "strict digest"),
        (
            "accounting",
            ["delivery", 1, "attachment_resolutions", 0],
            5,
            "planned and resolved attachments",
        ),
        (
            "late",
            ["late_sync", "output"],
            True,
            "final deadline and cancellation boundary",
        ),
        ("residual", ["transient_regressions_denied"], [1, 2, 3], "clock guard"),
    )

    def run(folder):
        v.series(folder, True)
        v.accounting(folder)
        v.revision(folder)
        v.residual(folder, True)

    with TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
        origin = v.R / "evidence" / "final"
        folder = Path(d) / "copy"
        shutil.copytree(origin, folder)
        run(folder)
        for file, path, value, reason in cases:
            data = v.get(folder, file)
            node = data
            for key in path[:-1]:
                node = node[key]
            v.need(node[path[-1]] != value, "mutation had no effect")
            node[path[-1]] = value
            name = file + ".json"
            (folder / name).write_bytes(json.dumps(data).encode())
            try:
                run(folder)
            except ValueError as exc:
                if not str(exc).startswith(reason):
                    raise
            else:
                raise RuntimeError(f"Undetected evidence error in {file}")
            finally:
                shutil.copyfile(origin / name, folder / name)
        run(folder)
    print("PASS", len(cases), "intentional evidence errors rejected at expected checks")


if __name__ == "__main__":
    exercise()
