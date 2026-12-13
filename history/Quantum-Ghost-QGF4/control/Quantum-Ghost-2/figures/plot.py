"""Generate two measured diagrams. Francisco Angulo de Lafuente · MIT."""

from pathlib import Path
import json
import sys
from PIL import Image, ImageFont, ImageDraw

out = Path(__file__).resolve().parent
data = json.loads((out.parent / "evidence/clean/measure.json").read_bytes())
fonts = {
    (s, b): ImageFont.truetype(sys.argv[1 + b], s)
    for s in (19, 21, 23, 26, 32, 36)
    for b in (0, 1)
}
ink = "#0c253a"
muted = "#53687a"
teal = "#006d65"
rust = "#9c491b"
grey = "#e6edf2"
paper = "#fbfdfe"
W, H = 1320, 640


def page(kicker, title):
    im = Image.new("RGB", (W, H), paper)
    d = ImageDraw.Draw(im)

    def label(x, y, t, size=21, color=ink, bold=0, anchor="lm"):
        d.text((x, y), t, font=fonts[size, bold], fill=color, anchor=anchor)

    d.rectangle((0, 0, W, 107), fill=ink)
    label(38, 30, "QUANTUM GHOST LIVE     /     " + kicker, 19, "#77ead9", 1)
    label(37, 76, title, 32, "white", 1)
    label(W - 38, 35, "RESEARCH   /   13 DEC 2026", 19, "#c6daea", 1, "rm")
    d.line((37, 581, W - 37, 581), fill="#d8e3ea", width=2)
    label(37, 608, "Francisco Angulo de Lafuente    /    MIT", 19, muted, 1)
    label(
        W - 37,
        608,
        "Internal experiments    •    Synthetic data    •    No network delay",
        19,
        muted,
        0,
        "rm",
    )
    return im, d, label


def quorum(skip):
    im, d, label = page("QGF2.2", "Which witnesses must be online before setup?")
    for k, (mode, caption) in enumerate(
        [
            ("performance", "QGF2    /    All three prepare"),
            ("selected", "QG22    /    Two selected in advance"),
        ]
    ):
        x = 36 + k * 643
        label(x, 152, caption, 26, ink, 1)
        nodes = {
            "A": (x + 100, 241),
            "B": (x + 500, 241),
            **{str(i + 1): (x + 60 + 240 * i, 420) for i in range(3)},
        }
        pair = "".join(s for s in "123" if s != skip)
        for a, b in ("AB", "A1", "A2", "A3", "B1", "B2", "B3"):
            if b == skip:
                if k:
                    continue
                xx, yy = nodes[a]
                tx, ty = nodes[b]
                for i in range(0, 20, 2):
                    d.line(
                        (
                            xx + (tx - xx) * i / 20,
                            yy + (ty - yy) * i / 20,
                            xx + (tx - xx) * (i + 1) / 20,
                            yy + (ty - yy) * (i + 1) / 20,
                        ),
                        fill=rust,
                        width=4,
                    )
            else:
                d.line(
                    (*nodes[a], *nodes[b]),
                    fill="#7aabb1" if a + b != "AB" else ink,
                    width=4,
                )
        for key, (a, b) in nodes.items():
            color = ink if key in "AB" else (teal if key != skip else grey)
            d.ellipse((a - 35, b - 35, a + 35, b + 35), fill=color)
            label(
                a,
                b,
                "W" + key if key.isdigit() else key,
                21,
                rust if key == skip else "white",
                1,
                "mm",
            )
        label(x + 300, 488, "Witness " + skip + " offline", 21, rust, 1, "mm")
        label(
            x + 300,
            534,
            (
                "Release blocked"
                if k == 0
                else "Pair " + pair + " can complete the release"
            ),
            23,
            rust if k == 0 else teal,
            1,
            "mm",
        )
    d.line((660, 140, 660, 552), fill=grey, width=3)
    return im


def fileview(mib):
    im, d, label = page("QGF2.1", "What is the unit of authorization?")
    row = next(
        r
        for r in data["files"]
        if r["arm"] == "selected" and r["file_bytes"] == mib * 1048576
    )
    count = (row["file_bytes"] + 4091) // 4092
    label(36, 146, f"{mib} MiB file     /     {count:,} padded pages", 23, ink, 1)
    label(1284, 146, "Page diagrams are schematic", 19, muted, 0, "rm")
    for k in (0, 1):
        y = 189 + k * 192
        d.rounded_rectangle(
            (36, y, 1284, y + 168), 14, fill="#eff4f7" if not k else "#e2f2ef"
        )
        label(
            60,
            y + 35,
            "Strict   /   default" if not k else "Atomic   /   explicit opt-in",
            23,
            ink,
            1,
        )
        label(
            60,
            y + 82,
            f"{count:,} decisions" if not k else "1 decision",
            32,
            ink if not k else teal,
            1,
        )
        label(
            60,
            y + 133,
            (
                "Independent veto on each page"
                if not k
                else "No veto after file key release"
            ),
            21,
            muted if not k else rust,
            1,
        )
        for j in range(7):
            x = 480 + j * 110
            d.rounded_rectangle(
                (x, y + 65, x + 94, y + 107), 7, fill=ink if not k else teal
            )
            label(
                x + 47,
                y + 86,
                str(j + 1) if j < 5 else ("…" if j == 5 else f"{count:,}"),
                19,
                "white",
                1,
                "mm",
            )
            if not k:
                d.line((x + 47, y + 37, x + 47, y + 64), fill=ink, width=3)
                d.ellipse((x + 40, y + 25, x + 54, y + 39), fill=teal)
        if k:
            d.line((480, y + 35, 1234, y + 35), fill=teal, width=4)
            d.ellipse((850, y + 27, 866, y + 43), fill=teal)
            for j in range(7):
                d.line(
                    (527 + j * 110, y + 35, 527 + j * 110, y + 64), fill=teal, width=2
                )
        caption = (
            "Each page gets fresh exchanges and approvals"
            if not k
            else f'QG22   /   {(row["unicast"]+row["control"])/1048576:.2f} MiB including one control set'
        )
        label(855, y + 136, caption, 19, ink, 1, "mm")
    return im


for key, frames in [
    ("quorum", [quorum(k) for k in "321"]),
    ("file", [fileview(k) for k in (1, 10, 100)]),
]:
    frames[0].save(out / (key + ".png"), optimize=True)
    frames[0].save(
        out / (key + ".gif"),
        save_all=True,
        append_images=frames[1:],
        duration=3200,
        loop=0,
        disposal=2,
    )
