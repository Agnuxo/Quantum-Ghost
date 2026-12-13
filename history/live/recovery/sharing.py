"""Exact enumeration for the retained-factor model. MIT. Francisco Angulo de Lafuente."""

import itertools
from collections import Counter
import json
from pathlib import Path
import sys
from dual import ROLES, need
from quorum import split, join


def singleton(bit):
    # Broadcast the single-bit variable to an entire 256-bit word.
    return bytes([255 * bit]) * 32


def enumerate_subsets():
    rows = []
    for key, u, v, p, q, r in itertools.product((0, 1), repeat=6):
        mask = key ^ u ^ v
        draws = iter(singleton(i) for i in (p, q, r))
        shares = split(singleton(mask), lambda n: next(draws))
        for pair in ("12", "13", "23"):
            need(join({i: shares[i] for i in pair}) == singleton(mask))
        observation = {
            "A": (u,),
            "B": (v,),
            "1": (p, q),
            "2": (mask ^ p, r),
            "3": (mask ^ q, mask ^ r),
        }
        for w in "123":
            need(shares[w] == b"".join(singleton(i) for i in observation[w]))
        rows.append((key, observation))
    result = []
    for n in range(32):
        names = "".join(r for j, r in enumerate(ROLES) if n & (1 << j))
        h = [Counter(), Counter()]
        for key, obs in rows:
            h[key][tuple(x for role in names for x in obs[role])] += 1
        allowed = "A" in names and "B" in names and len(names) >= 4
        identical = h[0] == h[1]
        disjoint = h[0].keys().isdisjoint(h[1])
        need(identical != disjoint and allowed == disjoint)
        distance = sum(abs(h[0][x] - h[1][x]) for x in h[0].keys() | h[1].keys()) / 64
        need(distance == int(allowed))
        result.append(
            dict(
                factors=names,
                authorized=allowed,
                observations_per_key=len(h[0]),
                total_variation=distance,
            )
        )
    need(sum(r["authorized"] for r in result) == 4)
    return dict(assignments=len(rows), subsets=result)


if __name__ == "__main__":
    data = enumerate_subsets()
    with Path(sys.argv[1]).open("x") as f:
        json.dump(data, f, indent=2)
    print("PASS 64 assignments x 32 subsets, 4 reconstructing and 28 independent")
