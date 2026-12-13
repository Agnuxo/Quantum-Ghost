"""Balanced two-size timing run with virtual WebAuthn. MIT."""

import sys, platform, statistics, time
from pathlib import Path
from importlib.metadata import version
from laboratory import sample, browser, fixture, run, need, write
from suite import backend_name


def trial(auth, n, pair):
    data = sample(n)
    with fixture(auth, data, pair) as (g, s):
        start = time.perf_counter_ns()
        plain, record = run(g, s, data)
        elapsed = time.perf_counter_ns() - start
        need(
            data == plain
            and record["attempts"] == record["consents"] == record["openings"] == 1
        )
        need(record["signers"] == 4 and not record["replacements"])
        need(record["control"] == 94181 and record["unicast"] == 768815)
        need(record["payload_bytes"] == 40 + 4112 * ((n + 4091) // 4092))
        return dict(**record, pair=pair, elapsed_ns=elapsed)


def main(path):
    sizes = [32, 1048576]
    with browser() as auth:
        rows = [trial(auth, n, "12") for n in sizes]
        for j in range(6):
            for n in sizes[:: 1 if j % 2 == 0 else -1]:
                r = trial(auth, n, ("12", "13", "23")[j % 3])
                rows.append(r)
                print(j, n, r["elapsed_ns"] // 1000000, r["total"], flush=True)
        write(
            path,
            dict(
                browser=auth[0].version,
                platform=platform.system(),
                python=platform.python_version(),
                crypto=version("cryptography"),
                pqcrypto=version("pqcrypto"),
                backend=backend_name,
                fido2=version("fido2"),
                warmup=rows[:2],
                trials=rows[2:],
            ),
        )


if __name__ == "__main__":
    main(sys.argv[1])
