"""Local QGF4 example with a fixed disposable payload. MIT."""

from lab import fixture, execute, need, fingerprint
import json


def main():
    with fixture(8201, "13") as (g, s, src, dst):
        calls = []

        def approve(event):
            calls.append(event.index)
            return True

        result = execute(g, s, src, dst, consent=approve)
        need(calls == [0, 1, 2] and fingerprint(dst) == s.expected)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
