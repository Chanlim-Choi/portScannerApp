#!/usr/bin/env python3
"""Draws Web/static/apple-touch-icon.png (180 x 180), the Home Screen icon
iOS uses, to match icon.svg. Standard library only: python3 Web/make_icon.py"""

import math
import struct
import zlib
from pathlib import Path

SIZE = 180
TOP = (0x2F, 0x8C, 0xFF)
BOTTOM = (0x58, 0x56, 0xD6)
CENTER = 90.0


def coverage(distance, half_width):
    """Antialiased coverage of a stroke or disc edge at a signed distance."""
    return max(0.0, min(1.0, half_width - distance + 0.5))


def segment_distance(px, py, ax, ay, bx, by):
    dx, dy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(px - (ax + t * dx), py - (ay + t * dy))


def pixel(x, y):
    px, py = x + 0.5, y + 0.5
    t = y / (SIZE - 1)
    color = [TOP[i] + (BOTTOM[i] - TOP[i]) * t for i in range(3)]

    def blend(alpha):
        for i in range(3):
            color[i] = color[i] * (1 - alpha) + 255 * alpha

    radius = math.hypot(px - CENTER, py - CENTER)
    blend(0.35 * coverage(abs(radius - 58), 3.5))
    blend(0.6 * coverage(abs(radius - 36), 3.5))
    blend(coverage(segment_distance(px, py, 90, 90, 131, 49), 4))
    blend(coverage(radius - 11, 0))
    blend(coverage(math.hypot(px - 122, py - 112) - 8, 0))
    return bytes(int(round(c)) for c in color)


def chunk(kind, data):
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body) & 0xFFFFFFFF)


def main():
    rows = b"".join(b"\x00" + b"".join(pixel(x, y) for x in range(SIZE)) for y in range(SIZE))
    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(rows, 9))
    png += chunk(b"IEND", b"")
    target = Path(__file__).resolve().parent / "static" / "apple-touch-icon.png"
    target.write_bytes(png)
    print("wrote", target, len(png), "bytes")


if __name__ == "__main__":
    main()
