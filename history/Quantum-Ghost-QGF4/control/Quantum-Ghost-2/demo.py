"""One local synthetic demonstrator per invocation. MIT."""

from pathlib import Path
import tempfile, sys, json
from contextlib import ExitStack
from hashlib import sha384

root = Path(__file__).resolve().parent


def run():
    import argparse

    parser = argparse.ArgumentParser(description="Synthetic QGF2.1 / QGF2.2 experiment")
    parser.add_argument(
        "--pair",
        choices=("12", "13", "23"),
        help="Use QG22 with only these two live witnesses.",
    )
    parser.add_argument(
        "--atomic-file",
        action="store_true",
        help="Change authorization to one whole file. No independent page veto.",
    )
    parser.add_argument("--bytes", type=int, default=8191)
    args = parser.parse_args()
    if not 1 <= args.bytes <= 104857600:
        parser.error("Use a size from 1 through 104857600")
    sys.path[:0] = [
        str(root / ("selected" if args.pair else "performance")),
        str(root / "stream"),
    ]
    from enrolled import Lab, Operation
    from parties import H
    from strict import transfer
    from atomic_file import send_file
    from files import fingerprint, require

    with tempfile.TemporaryDirectory() as t, ExitStack() as stack:
        folder = Path(t)
        src, dest = folder / "source", folder / "recovered"
        with src.open("xb") as out:
            for i in range(0, args.bytes, 65536):
                out.write((bytes(range(256)) * 256)[: min(65536, args.bytes - i)])
        expected = fingerprint(src)
        lab = Lab(folder, stack, **({"available": args.pair} if args.pair else {}))

        def approve(*args):
            return True  # scripted test data only

        def factory(lab, stack, nonce):
            return Operation(
                lab, stack, nonce, seats=args.pair, intent=H(b"QG22/stream", nonce)
            )

        if args.atomic_file:
            row = send_file(
                lab,
                src,
                dest,
                folder / "ciphertext",
                consent=approve,
                expected=expected,
                unit="one-indivisible-file",
                seats=args.pair,
            )
        else:
            row = transfer(
                lab,
                src,
                dest,
                approve,
                expected,
                selected=factory if args.pair else None,
            )
        require(fingerprint(dest) == expected)
        print(
            json.dumps(
                {
                    "input": "synthetic",
                    "approval": "simulated",
                    "paired_witnesses": args.pair,
                    "unit": "file" if args.atomic_file else "page",
                    "observations": row,
                },
                indent=2,
            )
        )


if __name__ == "__main__":
    run()
