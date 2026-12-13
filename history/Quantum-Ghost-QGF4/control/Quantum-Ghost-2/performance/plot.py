"""Plot measured release times and byte counts. Francisco Angulo de Lafuente · MIT."""

from pathlib import Path
import json
import sys
from PIL import Image, ImageDraw, ImageFont

root = Path(sys.argv[1])
data = json.loads((root / "results/paired.json").read_bytes())
trial = data["blocks"][0]
arms = data["summary"]
reference = trial["QGF1"]["routed"]
op = trial["parallel"]
direct = sum(n for n, ok in op["frames"] if ok)
upload = op["routed"] - direct
legs = op["unicast"] + upload
navy, gray, teal, amber, pale = "#102a42", "#4b6478", "#006e67", "#954317", "#e7eef2"
bars = ["#6b8190", "#438292", "#247777", teal]
font = {
    (s, b): ImageFont.truetype(sys.argv[2 + b], s)
    for s in (19, 21, 22, 23, 26, 34)
    for b in (0, 1)
}


def frame(which):
    im = Image.new("RGB", (1360, 770), "#fbfdfe")
    d = ImageDraw.Draw(im)

    def write(x, y, txt, s=22, c=navy, b=0, right=False):
        d.text((x, y), txt, fill=c, font=font[s, b], anchor="rm" if right else "lm")

    d.rectangle((0, 0, 1360, 107), fill=navy)
    write(
        42,
        34,
        "QUANTUM GHOST LIVE     /     QGF2     •     CONTROLLED LOCAL EXPERIMENT",
        19,
        "#76ddd0",
        1,
    )
    write(40, 76, "Release time and delivery cost", 34, "white", 1)
    write(1318, 73, "12 matched blocks   /   48 trials", 22, "#dbe9ee", 0, True)
    write(40, 151, "Median release time", 26, navy, 1)
    write(
        1318,
        151,
        "Milliseconds    •    whiskers show the observed range",
        21,
        gray,
        0,
        True,
    )
    start, width = 405, 708
    for i, (tag, label) in enumerate(
        zip(
            ("QGF1", "grouped", "native", "parallel"),
            (
                "QGF1   ·   original",
                "QGF2   ·   grouped signatures",
                "QGF2   ·   OpenSSL signer",
                "QGF2   ·   signer + four workers",
            ),
        )
    ):
        a = arms[tag]
        y = 207 + i * 52
        t = a["median_ms"]
        write(40, y, label, 22, navy, i == 3)
        d.rectangle((start, y - 9, start + width, y + 9), fill=pale)
        d.rectangle((start, y - 9, start + t * width / 2500, y + 9), fill=bars[i])
        x1, x2 = [start + a[k] * width / 2500 for k in ("low_ms", "high_ms")]
        d.line((x1, y, x2, y), fill=navy, width=3)
        for x in (x1, x2):
            d.line((x, y - 14, x, y + 14), fill=navy, width=3)
        write(1318, y, f"{t:,.1f} ms", 23, navy, 1, True)
    d.line((40, 403, 1320, 403), fill="#c9d8df", width=2)
    write(40, 443, "Bytes per approved object", 26, navy, 1)
    write(1318, 443, "QGF1 reference    •    955,780 routed bytes", 21, gray, 0, True)

    def at(v):
        return start + v * width / 1350000

    variants = [
        ("One shared publication", op["routed"]),
        ("Direct unicast", op["unicast"]),
        ("Store upload + downloads", legs),
    ]
    for i, (label, n) in enumerate(variants):
        y = 504 + i * 62
        col = teal if n < reference else amber
        if which == i:
            d.rounded_rectangle(
                (24, y - 26, 1336, y + 26), 8, fill=("#e1f3ef" if i == 0 else "#faede4")
            )
        write(40, y, label, 22, navy, i == which)
        d.rectangle((start, y - 9, at(1350000), y + 9), fill=pale)
        d.rectangle((start, y - 9, at(n), y + 9), fill=col)
        d.line((at(reference), y - 17, at(reference), y + 17), fill=navy, width=3)
        write(1318, y, f"{n:,}", 23, col, 1, True)
    d.rectangle((0, 680, 1360, 770), fill="#e8eff3")
    note = [
        "Shared medium   /   Each of eight attachments enters the medium once.",
        "Direct unicast   /   Nineteen copies reach their individual recipients.",
        "Remote store   /   Counting both uploads and downloads increases traffic.",
    ][which]
    write(40, 707, note, 22, navy, 1)
    write(
        40,
        742,
        "Application bytes only   •   Network delay excluded   •   Francisco Angulo de Lafuente   /   MIT",
        19,
        gray,
    )
    return im


images = [frame(i) for i in range(3)]
images[0].save(root / "comparison.png", optimize=True)
images[0].save(
    root / "comparison.gif",
    save_all=True,
    append_images=images[1:],
    duration=3600,
    loop=0,
    disposal=2,
)
