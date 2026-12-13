"""Generate QGF4 teaching diagrams using Pillow and caller-supplied fonts. MIT."""

import sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

R = Path(__file__).parent
ink = "#10273B"
teal = "#00665F"
pale = "#E0F5F0"
rust = "#923815"
paper = "#F5F8FB"


def frame(head, deck):
    global im, d
    im = Image.new("RGB", (1140, 426), paper)
    d = ImageDraw.Draw(im)
    d.rectangle((0, 0, 1140, 107), fill=ink)
    tx(36, 20, "QUANTUM GHOST    /    QGF4     +     " + head, 17, "#77EDCF")
    tx(36, 49, deck, 32, "white")
    tx(36, 387, "Francisco Angulo de Lafuente    /    MIT", 16, teal)
    tx(1104, 387, "Synthetic observations    ·    Local research", 16, ink, "ra")


def tx(x, y, s, n, c, anchor="la", bold=True):
    f = ImageFont.truetype(sys.argv[2 if bold else 1], n)
    l, t, r, b = d.textbbox((x, y), s, font=f, anchor=anchor)
    assert l >= 0 and r <= 1140 and b <= 426, s
    d.text((x, y), s, font=f, anchor=anchor, fill=c)


def output(stem, frames):
    frames[-1].save(R / (stem + ".png"))
    frames[0].save(
        R / (stem + ".gif"),
        save_all=True,
        append_images=frames[1:],
        duration=[1400] * (len(frames) - 1) + [3600],
        loop=0,
        disposal=2,
    )


def flow():
    steps = [
        ("01", "File request", "Two durable claims"),
        ("02", "Page decision", "One new consent"),
        ("03", "Four signers", "A, B and two witnesses"),
        ("04", "Publish", "After all pages verify"),
    ]
    labels = [
        "Pin the file, recipient, time limit and permitted pairs.",
        "Every attempt requires a new decision for at most 4,092 bytes.",
        "Fence the request before asking for the final witness grant.",
        "Finish both chains and authenticate all staged data before publication.",
    ]
    frames = []
    for current in range(4):
        frame("STRICT POLICY", "How does a file pass through QGF4?")
        for i, (tag, title, sub) in enumerate(steps):
            x = 36 + 271 * i
            d.rounded_rectangle(
                (x, 138, x + 254, 270),
                radius=10,
                fill=pale if i <= current else "#E6EBF0",
            )
            tx(x + 16, 148, tag, 20, teal if i <= current else ink)
            tx(x + 16, 181, title, 23, ink)
            tx(x + 16, 225, sub, 18, ink, bold=False)
            if i <= current:
                d.rectangle((x, 280, x + 254, 284), fill=teal)
        tx(36, 309, labels[current], 23, ink)
        frames.append(im)
    output("flow", frames)


def limits():
    frames = []
    for active in range(4):
        frame("CONTROLLED RESTORE", "Can the same request produce a second file?")
        for i, label in enumerate(
            ["Neither store", "Left only", "Right only", "Both stores"]
        ):
            x = 36 + 271 * i
            d.rounded_rectangle(
                (x, 134, x + 254, 283), radius=9, fill="#FFEBDD" if i == 3 else pale
            )
            tx(x + 125, 149, label, 20, ink, "ma")
            for j in range(2):
                live = i != 3 and i != j + 1
                px = x + 76 + 96 * j
                d.ellipse((px - 20, 188, px + 20, 228), fill=teal if live else rust)
                tx(px, 193, ("L", "R")[j], 19, "white", "ma")
            tx(
                x + 125,
                239,
                ("Reauthorized" if i == 3 else "Blocked") if i <= active else "Pending",
                21,
                rust if i == 3 else teal,
                "ma",
            )
        tx(
            36,
            301,
            "Green records remember the request. Orange records were restored to an earlier snapshot.",
            20,
            ink,
            bold=False,
        )
        tx(
            36,
            333,
            "With both records restored, a new consent allowed another output.",
            21,
            rust,
        )
        frames.append(im)
    output("restore", frames)


if __name__ == "__main__":
    flow()
    limits()
