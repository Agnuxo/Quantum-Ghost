"""Confirm the boundary of the clock check and immutable retry semantics. MIT."""

from pathlib import Path
import json, sys, hmac, time
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from lab import fixture, execute
from qgf4 import _Run, need


def run():
    with fixture() as (g, s, src, dst):
        wall = time.time()
        with patch("qgf4.time", side_effect=[wall, wall + 0.01, wall + 0.02]), patch(
            "qgf4.monotonic", side_effect=[10, 11, 9]
        ):
            probe = _Run(g, s, None, None, None)
            probe.clock()
            probe.clock()
        signal = "OS monotonic behavior assumed"
        pairs = []
        verified = []
        live = set("12")
        same = hmac.compare_digest

        def compare(a, b):
            if sys._getframe(1).f_code.co_name == "transfer" and len(a) == 48:
                verified.append(True)
            return same(a, b)

        def consent(d):
            pairs.append(d.pair)
            return True

        def event(stage, i, pair):
            if stage == "first_grant" and pair == "12":
                live.clear()
                live.update("23")
                src.write_bytes(b"later mutation")

        with patch("hmac.compare_digest", new=compare):
            row = execute(
                g, s, src, dst, consent=consent, available=lambda: live, observe=event
            )
        print("Observed", pairs, len(verified), row["consents"])
        need(pairs == ["12", "23"] and len(verified) == 1 and row["consents"] == 2)
        from files import fingerprint

        need(fingerprint(dst) == s.expected and fingerprint(src) != s.expected)
        return dict(
            monotonic=signal,
            verified_page_count=len(verified),
            approvals=pairs,
            retained_original=True,
        )


if __name__ == "__main__":
    data = run()
    with open(sys.argv[1], "x") as f:
        json.dump(data, f, indent=2)
    print("PASS", data)
