#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Generate NARF boot-logo pixel blobs from the sloth grid artwork.

Source of truth: graphics/assets/narf-sloth-grid.png — the 2x2 grid of
sloth logo variants (1254x1254, supplied 2026-11-09). This script crops
the two quadrants used at boot, downscales them with Lanczos, and emits
raw RGB565 little-endian pixel data (no header) for the kernel to
`include_bytes!`.

Outputs (written next to the grid PNG):
  boot-tile.rgb565     — the bottom-right ("lying") sloth with the
                         "narf" wordmark cut away and its cream ground
                         made transparent, 80x45. One tile per CPU,
                         Tux-style, across the top of the end-of-boot
                         panel. Transparent pixels hold the colour key
                         TRANSPARENT_KEY, which the blit skips.
  splash-circle.rgb565 — bottom-left quadrant (orange circle), 256x256.
                         Single centered logo for the virtio-gpu early
                         splash. Opaque (its black ground is the art).

Cutting the sloth out of the lying quadrant (`cut_lying_sloth`):
  1. The wordmark letters are the thick near-black blobs: a
     morphological opening of the dark mask drops the sloth's thin
     outlines and keeps the letter strokes, and a flood fill from the
     letters' rows keeps only the blobs that belong to the word (the
     thick shadow under the sloth's head is not reached).
  2. Background is the cream ground plus the letters, flood-filled
     from the quadrant's edges, so the cream face and claws enclosed
     by the dark outline survive.
  3. Where a claw rested on a letter, a thin band of the letter's
     black is kept as the claw's outline instead of a hard cut; specks
     not joined to the sloth are dropped.
  4. The cut-out is cropped to the sloth and downscaled with
     premultiplied alpha (so the cream ground never bleeds into the
     edge), then thresholded at half coverage to a colour key.

Why RGB565: the framebuffer is XRGB8888, so RGB888 would blit with a
trivial pack — but RGB565 halves the embedded size (tile 14 KiB ->
7 KiB, circle 256 KiB -> 128 KiB, total ~135 KiB) for no visible loss
at these sizes: the art is flat colours and the blit expands 5/6-bit
channels back to 8-bit. No PNG decoder in the kernel (deliberate):
the decode happens here, at authoring time, and the checked-in blobs
are reproducible from the grid PNG.

Usage:
  python3 graphics/tools/gen_boot_logo.py [--check]
  --check verifies the checked-in blobs match a fresh regeneration
  (byte-identical) and exits non-zero on any drift.

Requires Pillow (pip install pillow).
"""

import hashlib
import struct
import sys
from pathlib import Path

from PIL import Image, ImageChops, ImageDraw, ImageFilter

HERE = Path(__file__).resolve().parent
ASSETS = HERE.parent / "assets"
GRID = ASSETS / "narf-sloth-grid.png"

# Lying-sloth tile: width in pixels; height follows the cut-out's
# aspect (567x319 at source -> 80x45).
TILE_WIDTH = 80
TILE_HEIGHT = 45
# RGB565 colour key for transparent tile pixels (magenta). Must match
# `logo::TRANSPARENT_KEY`; no pixel of the art maps to it (asserted).
TRANSPARENT_KEY = 0xF81F

# (name, quadrant origin, output path)
TARGETS = (
    # bottom-right: lying sloth, the per-CPU tile (text cut away).
    ("bottom-right", (1, 1), ASSETS / "boot-tile.rgb565"),
    # bottom-left: orange circle, the centered early-splash logo.
    ("bottom-left", (0, 1), ASSETS / "splash-circle.rgb565"),
)
CIRCLE_SIZE = 256

# Wordmark detection in the lying quadrant (627x627 source pixels).
DARK_LUMA = 70          # luma below this is outline or letter
LETTER_STROKE = 15      # opening size: thinner dark runs are outlines
LETTER_ROW = 420        # a row through every letter of "narf"
# The 'a' cap is cut off from its stem by the claws, so it is seeded
# directly: letter rows below the sloth, right of its curled arm.
LETTER_SEED_ROWS = range(340, 470, 4)
LETTER_SEED_X0 = 180
SLOTH_SEED = (300, 200)  # a pixel inside the sloth's body


def is_cream(r, g, b):
    return r > 225 and g > 215 and b > 195


def cut_lying_sloth(quad):
    """Return the lying sloth as RGBA with the wordmark and ground
    made transparent, cropped to the sloth."""
    quad = quad.convert("RGB")
    w, h = quad.size
    dark = quad.convert("L").point(lambda v: 255 if v < DARK_LUMA else 0)
    k = LETTER_STROKE
    core = dark.filter(ImageFilter.MinFilter(k)).filter(ImageFilter.MaxFilter(k))
    seeds = [(x, LETTER_ROW) for x in range(w)]
    seeds += [(x, y) for y in LETTER_SEED_ROWS for x in range(LETTER_SEED_X0, w)]
    for seed in seeds:
        if core.getpixel(seed) == 255:
            ImageDraw.floodfill(core, seed, 128)
    letters = core.point(lambda v: 255 if v == 128 else 0)
    letters = letters.filter(ImageFilter.MaxFilter(5))

    ground = Image.new("L", (w, h), 0)
    src, lp, gp = quad.load(), letters.load(), ground.load()
    for y in range(h):
        for x in range(w):
            if lp[x, y] or is_cream(*src[x, y]):
                gp[x, y] = 255
    for seed in ((0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1), (w // 2, h - 1)):
        if ground.getpixel(seed) == 255:
            ImageDraw.floodfill(ground, seed, 128)
    sloth = ground.point(lambda v: 0 if v == 128 else 255)

    band = ImageChops.multiply(letters, sloth.filter(ImageFilter.MaxFilter(7)))
    alpha = ImageChops.lighter(sloth, band)
    alpha = alpha.filter(ImageFilter.MinFilter(3)).filter(ImageFilter.MaxFilter(3))
    ImageDraw.floodfill(alpha, SLOTH_SEED, 128)
    alpha = alpha.point(lambda v: 255 if v == 128 else 0)

    box = alpha.getbbox()
    rgba = quad.copy()
    rgba.putalpha(alpha)
    return rgba.crop(box)


def keyed_tile(cut, width, height):
    """Downscale an RGBA cut-out with premultiplied alpha and threshold
    coverage at one half: covered pixels keep their colour, the rest
    become the colour key."""
    alpha = cut.getchannel("A")
    pre = Image.composite(cut.convert("RGB"), Image.new("RGB", cut.size), alpha)
    pre = pre.resize((width, height), Image.LANCZOS)
    alpha = alpha.resize((width, height), Image.LANCZOS)
    out = bytearray()
    pp, ap = pre.load(), alpha.load()
    for y in range(height):
        for x in range(width):
            a = ap[x, y]
            if a < 128:
                out += struct.pack("<H", TRANSPARENT_KEY)
                continue
            r, g, b = (min(255, round(c * 255 / a)) for c in pp[x, y])
            px = rgb565((r, g, b))
            # Nudge an art pixel that would alias the key off it.
            if px == struct.pack("<H", TRANSPARENT_KEY):
                px = rgb565((r, g ^ 4, b))
            out += px
    return bytes(out)


def rgb565(pixel):
    r, g, b = pixel[:3]
    return struct.pack(
        "<H", ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)
    )


def quadrant(grid, origin):
    w, h = grid.size
    qw, qh = w // 2, h // 2
    qx, qy = origin
    return grid.crop((qx * qw, qy * qh, (qx + 1) * qw, (qy + 1) * qh))


def generate(grid):
    blobs = {}
    for name, origin, _out in TARGETS:
        quad = quadrant(grid, origin)
        if name == "bottom-right":
            cut = cut_lying_sloth(quad)
            data = keyed_tile(cut, TILE_WIDTH, TILE_HEIGHT)
            blobs[name] = ((TILE_WIDTH, TILE_HEIGHT), data)
        else:
            size = CIRCLE_SIZE
            small = quad.convert("RGB").resize((size, size), Image.LANCZOS)
            data = b"".join(rgb565(small.getpixel((x, y)))
                            for y in range(size) for x in range(size))
            key = struct.pack("<H", TRANSPARENT_KEY)
            assert all(data[i:i + 2] != key for i in range(0, len(data), 2)), \
                "opaque logo contains the transparent colour key"
            blobs[name] = ((size, size), data)
    return blobs


def main():
    check = "--check" in sys.argv
    grid = Image.open(GRID)
    assert grid.size == (1254, 1254), f"unexpected grid size {grid.size}"
    blobs = generate(grid)
    ok = True
    for name, _origin, out in TARGETS:
        (sw, sh), data = blobs[name]
        digest = hashlib.sha256(data).hexdigest()[:16]
        if check:
            current = out.read_bytes() if out.exists() else b""
            match = current == data
            ok = ok and match
            print(f"{out.name}: {len(data)} bytes sha256:{digest} "
                  f"{'OK' if match else 'DRIFT — regenerate'}")
        else:
            out.write_bytes(data)
            print(f"{out.name}: {len(data)} bytes ({sw}x{sh} RGB565) "
                  f"sha256:{digest}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
