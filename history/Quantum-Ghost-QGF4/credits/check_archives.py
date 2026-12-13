"""Audit local dependency archives and notice bytes without installing or importing them. MIT."""

from pathlib import Path
import hashlib, base64, json, tarfile, zipfile, sys, argparse
from email.parser import BytesParser

R = Path(__file__).resolve().parents[1]


def need(ok, message):
    if not ok:
        raise ValueError(message)


def read_archive(path, digest):
    need(path.name == Path(path.name).name and path.is_file(), path.name)
    with path.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    need(actual == digest, path.name + " digest")


def check(folder, lib=None):
    rows = json.loads((R / "credits/inventory.json").read_bytes())
    for row in rows:
        label = row["name"]
        if label == "OpenSSL":
            if lib is not None:
                read_archive(lib, row["sha256"])
            continue

        def preserve(entry, blob):
            need(
                (R / entry["file"]).read_bytes() == blob
                and entry["sha256"] == hashlib.sha256(blob).hexdigest(),
                label + " notice differs",
            )

        if label.startswith("@"):
            p = folder / row["source"].rsplit("/", 1)[1]
            read_archive(p, row["sha256"])
            need(
                "sha512-"
                + base64.b64encode(hashlib.sha512(p.read_bytes()).digest()).decode()
                == row["integrity"],
                label + " integrity",
            )
            with tarfile.open(p, "r:gz") as t:
                pkg = json.load(t.extractfile("package/package.json"))
                need(
                    all(
                        pkg[k] == row[k]
                        for k in ("name", "version", "license", "author")
                    ),
                    label + " metadata",
                )
                need(len(row["notices"]) == 1, label + " inventory")
                preserve(row["notices"][0], t.extractfile("package/LICENSE").read())
        else:
            p = folder / row["archive"]
            read_archive(p, row["sha256"])
            with zipfile.ZipFile(p) as wheel:
                (meta,) = [
                    n for n in wheel.namelist() if n.endswith(".dist-info/METADATA")
                ]
                info = BytesParser().parsebytes(wheel.read(meta))
                author = info["Author"] or info["Author-email"].split("<")[
                    0
                ].strip().strip('"')
                need(
                    (
                        info["Name"].lower(),
                        info["Version"],
                        info["License-Expression"],
                        author,
                    )
                    == (label, row["version"], row["license"], row["author"]),
                    label + " metadata",
                )
                available = {
                    Path(n).name: n
                    for n in wheel.namelist()
                    if ".dist-info/licenses/" in n and not n.endswith("/")
                }
                need(
                    set(available) == {Path(a["file"]).name for a in row["notices"]},
                    label + " notices",
                )
                for entry in row["notices"]:
                    preserve(entry, wheel.read(available[Path(entry["file"]).name]))
        print("PASS", label, row["version"])
    print(
        "PASS local registry archive comparison. External libcrypto digest checked:",
        lib is not None,
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(
        description="Supply trusted local archives for the exact release recorded in inventory.json."
    )
    p.add_argument("folder", type=Path)
    p.add_argument("--libcrypto", type=Path)
    args = p.parse_args()
    check(args.folder, args.libcrypto)
