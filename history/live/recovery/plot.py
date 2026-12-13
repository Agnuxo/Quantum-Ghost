"""Plot ordered retirement measurements. Optional Pillow 10.4. MIT. Francisco Angulo de Lafuente."""

import json, sys, statistics
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

root = Path(__file__).parent
out = Path(sys.argv[1])
files = [json.loads((root / "results" / (k + ".json")).read_bytes()) for k in ("local", "remote")]
samples = [sorted(v["all_confirmed_ms"] for v in f["retirements"]) for f in files]
colors = ["#FAA94F", "#4CE3D1"]
white = "#F6FAFF"
muted = "#C4D4E1"
dark = "#0C1928"
regular, bold = sys.argv[2:]


def frame(count):
    im = Image.new("RGB", (1200, 630), dark)
    g = ImageDraw.Draw(im)

    def label(x, y, msg, n=20, color=white, strong=False, anchor="la"):
        g.text(
            (x, y),
            msg,
            font=ImageFont.truetype(bold if strong else regular, n),
            fill=color,
            anchor=anchor,
        )

    label(
        51,
        30,
        "QUANTUM GHOST LIVE     /     QGC1     /     30 TRIALS PER SERIES",
        18,
        colors[1],
        True,
    )
    label(48, 66, "Time to confirm retirement", 43, white, True)
    label(
        51,
        132,
        "From the signing decision through five journal commits and five custodian acknowledgments",
        21,
        muted,
    )
    x = lambda i: round(116 + 997 * i / 29)
    y = lambda ms: round(508 - 300 * (ms - 2) / 3)
    for t in (2, 2.5, 3, 3.5, 4, 4.5, 5):
        g.line((107, y(t), 1127, y(t)), fill="#304557", width=1)
        label(95, y(t), f"{t:.1f}", 17, muted, False, "rm")
    label(55, 169, "ms", 17, muted, True)
    for i in [0, 4, 9, 14, 19, 24, 29]:
        label(x(i), 529, str(i + 1), 17, muted, False, "mm")
    for j, (s, name) in enumerate(zip(samples, ["Local", "Two machines"])):
        start = 300 + 395 * j
        color = colors[j]
        g.line((start, 181, start + 30, 181), fill=color, width=5)
        label(start + 44, 166, f"{name}    {statistics.median(s):.3f} ms median", 20, color, True)
        seq = [(x(i), y(s[i])) for i in range(count)]
        if len(seq) > 1:
            g.line(seq, fill=color, width=3)
        for i, jj in seq:
            g.ellipse((i - 5, jj - 5, i + 5, jj + 5), fill=color, outline=dark, width=1)
    label(611, 555, "Trial rank within each series, fastest to slowest", 17, muted, False, "mm")
    g.line((51, 578, 1148, 578), fill="#304557", width=1)
    label(51, 591, "Francisco Angulo de Lafuente", 17, white, True)
    label(
        1147, 591, "Processes already running    /    Held notices excluded", 17, muted, False, "ra"
    )
    return im


images = [frame(i) for i in range(1, 31)]
images[-1].save(out / "retirement.png")
images[0].save(
    out / "retirement.gif",
    save_all=True,
    append_images=images[1:],
    loop=0,
    duration=[105] * 29 + [3800],
    disposal=1,
    optimize=True,
)
