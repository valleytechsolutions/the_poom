#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 THE POOM
"""Render LOOKOUT host-test framebuffer dumps (.bin) to PNG files.

Each .bin is the 1024-byte 128x64 SSD1306 buffer written by
tests/host/test_lookout_ui.c: page layout, byte = (y / 8) * 128 + x,
bit = y % 8. The script writes one scaled PNG per screen plus a contact
sheet (all_screens.png) so every screen can be reviewed at a glance.

usage: render_screens.py <dump_dir> [scale]
"""

import os
import sys

from PIL import Image, ImageDraw

WIDTH = 128
HEIGHT = 64
ON = (235, 245, 255)
OFF = (8, 10, 14)
GRID = (28, 32, 40)


def load(path):
    with open(path, "rb") as handle:
        data = handle.read()
    if len(data) != WIDTH * HEIGHT // 8:
        raise ValueError("%s: expected 1024 bytes, got %d" % (path, len(data)))
    img = Image.new("RGB", (WIDTH, HEIGHT), OFF)
    px = img.load()
    for y in range(HEIGHT):
        for x in range(WIDTH):
            if data[(y >> 3) * WIDTH + x] & (1 << (y & 7)):
                px[x, y] = ON
    return img


def scaled(img, scale):
    big = img.resize((WIDTH * scale, HEIGHT * scale), Image.NEAREST)
    if scale >= 4:
        # Faint pixel grid so single-pixel misalignments are easy to spot.
        draw = ImageDraw.Draw(big)
        for x in range(0, WIDTH * scale, scale):
            draw.line([(x, 0), (x, HEIGHT * scale - 1)], fill=GRID)
        for y in range(0, HEIGHT * scale, scale):
            draw.line([(0, y), (WIDTH * scale - 1, y)], fill=GRID)
        # Redraw lit pixels over the grid lines.
        src = img.load()
        for y in range(HEIGHT):
            for x in range(WIDTH):
                if src[x, y] == ON:
                    draw.rectangle([x * scale, y * scale,
                                    x * scale + scale - 1, y * scale + scale - 1], fill=ON)
    return big


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip())
        return 2
    folder = argv[1]
    scale = int(argv[2]) if len(argv) > 2 else 4
    names = sorted(n for n in os.listdir(folder) if n.endswith(".bin"))
    if not names:
        print("no .bin dumps in %s" % folder)
        return 1
    tiles = []
    for name in names:
        img = load(os.path.join(folder, name))
        out = os.path.join(folder, name[:-4] + ".png")
        scaled(img, scale).save(out)
        tiles.append((name[:-4], img))
        print("wrote %s" % out)

    # Contact sheet: 3 columns, 3x scale, label under each screen.
    cols = 3
    tile_scale = 3
    label_h = 16
    pad = 10
    tw = WIDTH * tile_scale
    th = HEIGHT * tile_scale
    rows = (len(tiles) + cols - 1) // cols
    sheet = Image.new("RGB", (pad + cols * (tw + pad), pad + rows * (th + label_h + pad)), (40, 44, 52))
    draw = ImageDraw.Draw(sheet)
    for i, (label, img) in enumerate(tiles):
        cx = pad + (i % cols) * (tw + pad)
        cy = pad + (i // cols) * (th + label_h + pad)
        sheet.paste(img.resize((tw, th), Image.NEAREST), (cx, cy))
        draw.text((cx, cy + th + 3), label, fill=(200, 210, 220))
    sheet_path = os.path.join(folder, "all_screens.png")
    sheet.save(sheet_path)
    print("wrote %s" % sheet_path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
