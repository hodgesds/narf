#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# SPDX-FileCopyrightText: NARF contributors
# Linux kernel credits: see LICENSES.md.

"""Generate NARF boot-logo pixel blobs from the lying-sloth artwork.

Source of truth: graphics/assets/narf-sloth-lying.png — the lying sloth
on a transparent ground (1774x887 RGBA). This script crops the empty
margin, downscales with Lanczos, and emits raw RGB565 little-endian
pixel data (no header) for the kernel to `include_bytes!`.

Outputs (written next to the PNG), both the whole sloth on a
transparent ground:
  boot-tile.rgb565    — 80x41. One tile per CPU, Tux-style, across the
                        top of the end-of-boot panel.
  splash-sloth.rgb565 — 352x182. Single centered logo for the virtio-gpu
                        early splash.

The downscale uses premultiplied alpha, so the stray colours under the
source's transparent pixels never bleed into the edge. Coverage is then
thresholded at one half: covered pixels keep their colour, the rest hold
the colour key TRANSPARENT_KEY, which the blit skips. The sloth's outline
is near-black, so the hard edge does not show on the dark boot screen.

Why RGB565: the framebuffer is XRGB8888, so RGB888 would blit with a
trivial pack — but RGB565 halves the embedded size against 32-bit pixels
(tile 13 KiB -> 6.4 KiB, splash 250 KiB -> 125 KiB) for no visible loss
at these sizes: the art is flat colours and the blit expands 5/6-bit
channels back to 8-bit. No PNG decoder in the kernel (deliberate):
the decode happens here, at authoring time, and the checked-in blobs
are reproducible from the PNG.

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

from PIL import Image

HERE = Path(__file__).resolve().parent
ASSETS = HERE.parent / "assets"
SOURCE = ASSETS / "narf-sloth-lying.png"

# RGB565 colour key for transparent pixels (magenta). Must match
# `logo::TRANSPARENT_KEY`; no pixel of the art maps to it.
TRANSPARENT_KEY = 0xF81F

# (output path, (width, height)). The heights follow the cropped
# sloth's aspect (1324x683) and must match the sizes in `logo.rs`.
TARGETS = (
    (ASSETS / "boot-tile.rgb565", (80, 41)),
    (ASSETS / "splash-sloth.rgb565", (352, 182)),
)


def keyed_logo(sloth, size):
    """Downscale an RGBA cut-out with premultiplied alpha and threshold
    coverage at one half: covered pixels keep their colour, the rest
    become the colour key."""
    alpha = sloth.getchannel("A")
    pre = Image.composite(sloth.convert("RGB"), Image.new("RGB", sloth.size), alpha)
    pre = pre.resize(size, Image.LANCZOS)
    alpha = alpha.resize(size, Image.LANCZOS)
    out = bytearray()
    pp, ap = pre.load(), alpha.load()
    for y in range(size[1]):
        for x in range(size[0]):
            a = ap[x, y]
            if a < 128:
                out += struct.pack("<H", TRANSPARENT_KEY)
                continue
            r, g, b = (min(255, round(c * 255 / a)) for c in pp[x, y])
            px = rgb565(r, g, b)
            # Nudge an art pixel that would alias the key off it.
            if px == TRANSPARENT_KEY:
                px = rgb565(r, g ^ 4, b)
            out += struct.pack("<H", px)
    return bytes(out)


def rgb565(r, g, b):
    return ((r >> 3) << 11) | ((g >> 2) << 5) | (b >> 3)


def main():
    check = "--check" in sys.argv
    art = Image.open(SOURCE)
    assert (art.size, art.mode) == ((1774, 887), "RGBA"), "unexpected source art"
    # Crop to the sloth, ignoring near-invisible specks in the margin.
    covered = art.getchannel("A").point(lambda v: 255 if v >= 128 else 0)
    sloth = art.crop(covered.getbbox())
    ok = True
    for out, (w, h) in TARGETS:
        data = keyed_logo(sloth, (w, h))
        digest = hashlib.sha256(data).hexdigest()[:16]
        if check:
            current = out.read_bytes() if out.exists() else b""
            match = current == data
            ok = ok and match
            print(f"{out.name}: {len(data)} bytes sha256:{digest} "
                  f"{'OK' if match else 'DRIFT — regenerate'}")
        else:
            out.write_bytes(data)
            print(f"{out.name}: {len(data)} bytes ({w}x{h} RGB565) "
                  f"sha256:{digest}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
