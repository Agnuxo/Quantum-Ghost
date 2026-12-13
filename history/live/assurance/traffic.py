"""Plot measured lengths, including the two unforwarded packets. Optional Pillow 10.4.
Francisco Angulo de Lafuente. MIT. Usage: python traffic.py <output folder> <regular.ttf> <bold.ttf>
"""

from pathlib import Path
import json
import sys
import itertools
from PIL import Image, ImageDraw, ImageFont

out = Path(sys.argv[1])
profiles = json.loads((Path(__file__).parent / "results/local.json").read_bytes())["profiles"]
x = lambda i: round(118 + 1000 * i / 49)
y = lambda n: round(491 - 302 * n / 250000)
colors = ("#FCB865", "#54E1CF")
data = [
    [0] + list(itertools.accumulate(t[0] for t in profiles[k]["trace_size_and_dispatch"]["12"]))
    for k in ("QGL2", "fixed128")
]
bg = "#0C1726"
ink = "#F6FAFF"
muted = "#B5C9DB"
grid = "#33465A"


def frame(end):
    img = Image.new("RGB", (1200, 630), bg)
    g = ImageDraw.Draw(img)

    def label(pos, text, size, color=ink, bold=False, anchor="la"):
        g.text(
            pos,
            text,
            fill=color,
            font=ImageFont.truetype(sys.argv[2 + int(bold)], size),
            anchor=anchor,
        )

    label((50, 28), "QUANTUM GHOST LIVE     /     PROTOCOL MEASUREMENTS", 18, muted, True)
    label((1146, 28), "49 PACKETS", 18, colors[1], True, "ra")
    label((48, 64), "Where the bytes go", 45, ink, True)
    label((50, 132), "Cumulative bytes generated", 21, muted)
    for i, txt in enumerate(["QGL2    239,288 B", "fixed128    104,888 B"]):
        left = 576 + i * 266
        g.line((left, 145, left + 28, 145), fill=colors[i], width=5)
        label((left + 42, 131), txt, 20, colors[i], True)
    g.rectangle((x(0), y(250000), x(28), 491), fill="#142639")
    for n in range(0, 250001, 50000):
        g.line((x(0), y(n), x(49), y(n)), fill=grid, width=1)
        label((101, y(n)), f"{n:,}", 17, muted, False, "rm")
    for i in [0, 7, 14, 21, 28, 35, 42, 49]:
        label((x(i), 510), str(i), 17, muted, False, "mm")
    g.line((x(28), y(250000), x(28), 491), fill="#7791A9", width=2)
    label((145, 212), "Seven handshakes", 22, ink, True)
    label((145, 247), "Both formats start with 65,618 bytes.", 19, muted)
    label((145, 276), "21 padded records follow.", 19, muted)
    for i, seq in enumerate(data):
        color = colors[i]
        points = [(x(t), y(seq[t])) for t in range(end + 1)]
        if len(points) > 1:
            g.line(points, fill=color, width=5, joint="curve")
        px, py = points[-1]
        g.ellipse((px - 6, py - 6, px + 6, py + 6), fill=color, outline=ink, width=1)
    label((618, 543), "Packet number", 17, muted, False, "mm")
    g.line((50, 566, 1150, 566), fill=grid, width=2)
    label((50, 584), "Francisco Angulo de Lafuente", 19, ink, True)
    label(
        (1150, 584),
        "Synthetic objects, 1 to 4,092 bytes   ·   Excludes transport overhead",
        18,
        muted,
        False,
        "ra",
    )
    return img


frames = [frame(i) for i in range(50)]
frames[-1].save(out / "traffic.png")
frames[0].save(
    out / "traffic.gif",
    save_all=True,
    append_images=frames[1:],
    loop=0,
    duration=[500] + [85] * 48 + [4000],
    optimize=True,
    disposal=1,
)
