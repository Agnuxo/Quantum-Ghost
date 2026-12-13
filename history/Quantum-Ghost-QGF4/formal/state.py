"""Exhaustive two-invocation abstraction of the QGF4 file claim rule. MIT."""

from collections import deque
from pathlib import Path
import json, sys


def explore(required, reset):
    # Two callers X and Y, one token. State is left and right owners,
    # progress of X and Y, and the set of unused one-shot resets.
    initial = (("-", "-"), (0, 0), tuple(reset))
    todo = deque([(initial, [])])
    seen = set()
    bad = None
    reach = False
    while todo:
        state, trace = todo.popleft()
        if state in seen:
            continue
        seen.add(state)
        owners, progress, available = state
        reach |= 3 in progress
        if progress == (3, 3) and bad is None:
            bad = trace
        for slot in available:
            j = "LR".index(slot)
            if owners[j] == "-":
                continue
            new = list(owners)
            new[j] = "-"
            todo.append(
                (
                    (tuple(new), progress, tuple(s for s in available if s != slot)),
                    trace + ["restore " + slot],
                )
            )
        for i, who in enumerate("XY"):
            pos = progress[i]
            if pos == 3:
                continue
            updated = list(owners)
            advance = list(progress)
            if pos < 2:
                side = "LR"[pos]
                if side in required and owners[pos] != "-":
                    continue
                if side in required:
                    updated[pos] = who
                label = who + (" claims " if side in required else " skips ") + side
            else:
                if not all(owners["LR".index(s)] == who for s in required):
                    continue
                label = who + " opens"
            advance[i] += 1
            todo.append(((tuple(updated), tuple(advance), available), trace + [label]))
    return dict(reachable=reach, states=len(seen), double_open=bad)


def run():
    data = {}
    for required in ("LR", "L", "R"):
        for lost in ("", "L", "R", "LR"):
            obs = explore(required, lost)
            if not obs["reachable"] or (obs["double_open"] is not None) != (
                set(required) <= set(lost)
            ):
                raise AssertionError((required, lost, obs))
            data[required + "/" + (lost or "none")] = obs
    return data


if __name__ == "__main__":
    data = run()
    with Path(sys.argv[1]).open("x") as f:
        json.dump(data, f, indent=2)
    print(
        "PASS 12 finite models",
        sum(r["states"] for r in data.values()),
        "states across configurations",
    )
