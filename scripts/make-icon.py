"""Draws the flat W/A application icon (solid colours only, no gradients).

Usage: python scripts/make-icon.py
Outputs: build/icon.ico (multi-size) and build/icon.png (512 px preview).
"""

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
S = 1024

INK = (20, 20, 20, 255)
PAPER = (239, 233, 221, 255)
ACCENT = (255, 90, 31, 255)

# Everything is drawn on a 1024x1024 canvas and scaled down.
SCALE = S / 1024.0


def sc(*values):
    return [v * SCALE for v in values]


img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

# Orange hard shadow behind the black tile, like the brand mark in the UI.
d.rectangle(sc(64, 64, 1012, 1012), fill=ACCENT)
# Black tile.
d.rectangle(sc(16, 16, 964, 964), fill=INK)
# Thin paper keyline inside the tile for contrast on dark taskbars.
d.rectangle(sc(16, 16, 964, 964), outline=PAPER, width=int(14 * SCALE))

stroke = int(84 * SCALE)

# "W" in orange.
w_points = [(170, 318), (250, 716), (322, 478), (394, 716), (474, 318)]
d.line(sc(*w_points[0], *w_points[1]), fill=ACCENT, width=stroke)
d.line(sc(*w_points[1], *w_points[2]), fill=ACCENT, width=stroke)
d.line(sc(*w_points[2], *w_points[3]), fill=ACCENT, width=stroke)
d.line(sc(*w_points[3], *w_points[4]), fill=ACCENT, width=stroke)
for px, py in w_points:
    r = stroke / 2 - 2
    d.ellipse(sc(px - r / SCALE, py - r / SCALE, px + r / SCALE, py + r / SCALE), fill=ACCENT)

# "A" in paper colour.
a_apex = (712, 318)
a_left = (566, 716)
a_right = (858, 716)
d.line(sc(*a_apex, *a_left), fill=PAPER, width=stroke)
d.line(sc(*a_apex, *a_right), fill=PAPER, width=stroke)
d.line(sc(624, 590, 800, 590), fill=PAPER, width=int(stroke * 0.82))
for px, py in (a_apex, a_left, a_right):
    r = stroke / 2 - 2
    d.ellipse(sc(px - r / SCALE, py - r / SCALE, px + r / SCALE, py + r / SCALE), fill=PAPER)

# Small orange block under the letters: an accent that survives 16 px downscale.
d.rectangle(sc(170, 790, 474, 838), fill=ACCENT)

BUILD.mkdir(parents=True, exist_ok=True)

base = img.resize((256, 256), Image.LANCZOS)
base.save(BUILD / "icon.png")
img.resize((512, 512), Image.LANCZOS).save(BUILD / "icon-512.png")

# Pillow writes a multi-resolution ICO from the largest image.
sizes = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
img.save(BUILD / "icon.ico", format="ICO", sizes=sizes)

# Preview strip on paper background to check readability at small sizes.
preview = Image.new("RGBA", (760, 300), PAPER)
x = 20
for size in (16, 24, 32, 48, 64, 128, 256):
    ic = img.resize((size, size), Image.LANCZOS)
    preview.alpha_composite(ic, (x, 20))
    x += size + 20
preview.convert("RGB").save(BUILD / "icon-preview.png")

print("icon written:", (BUILD / "icon.ico").stat().st_size, "bytes")
