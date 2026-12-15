#!/usr/bin/env python3
"""Generate crisp RGBA PNG shield icons for LinkGuard using Python stdlib only."""

import math
import os
import struct
import zlib


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    chunk = chunk_type + data
    crc = zlib.crc32(chunk) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk + struct.pack(">I", crc)


def write_png(path: str, width: int, height: int, rgba_bytes: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    raw_rows = bytearray()
    stride = width * 4
    for y in range(height):
        raw_rows.append(0)  # filter type 0 (None)
        raw_rows.extend(rgba_bytes[y * stride : (y + 1) * stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=9)

    png_data = (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )
    with open(path, "wb") as f:
        f.write(png_data)


def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else (hi if v > hi else v)


def _smoothstep(edge0: float, edge1: float, x: float) -> float:
    t = _clamp((x - edge0) / (edge1 - edge0))
    return t * t * (3.0 - 2.0 * t)


def _dist_point_to_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx = bx - ax
    vy = by - ay
    wx = px - ax
    wy = py - ay
    c1 = wx * vx + wy * vy
    if c1 <= 0.0:
        return math.hypot(px - ax, py - ay)
    c2 = vx * vx + vy * vy
    if c2 <= c1:
        return math.hypot(px - bx, py - by)
    b = c1 / c2
    proj_x = ax + b * vx
    proj_y = ay + b * vy
    return math.hypot(px - proj_x, py - proj_y)


def _shield_sdf(nx: float, ny: float) -> float:
    """
    Signed distance-like value (< 0 inside shield) in normalized coordinates [-1, 1].
    Top is ny = -0.82, bottom tip is ny = 0.88.
    """
    ax = abs(nx)
    top_y = -0.82
    mid_y = -0.02
    bot_y = 0.88

    if ny < top_y:
        # Outside above top edge
        if ax <= 0.72:
            return top_y - ny
        return math.hypot(ax - 0.72, top_y - ny)

    if ny <= mid_y:
        # Upper shield body: gentle taper from 0.74 to 0.70, curved top corners
        t = (ny - top_y) / (mid_y - top_y)
        half_w = 0.74 - 0.04 * t
        # Slight upward arch on top edge
        arch_top = top_y + 0.08 * (ax / 0.74) ** 2
        if ny < arch_top:
            return arch_top - ny
        return ax - half_w

    if ny <= bot_y:
        # Lower tapered curve to pointed bottom
        t = (ny - mid_y) / (bot_y - mid_y)
        half_w = 0.70 * (1.0 - t ** 1.35)
        return (ax - half_w) * 0.85

    return math.hypot(ax, ny - bot_y)


def render_shield_icon(size: int) -> bytes:
    buf = bytearray(size * size * 4)
    aa = 2.2 / size

    for y in range(size):
        ny = ((y + 0.5) / size) * 2.0 - 1.0
        for x in range(size):
            nx = ((x + 0.5) / size) * 2.0 - 1.0

            d = _shield_sdf(nx, ny)
            alpha = 1.0 - _smoothstep(-aa, aa, d)
            if alpha <= 0.001:
                continue

            # Rich navy -> emerald/teal diagonal gradient
            grad_t = _clamp((nx * 0.4 + ny * 0.6 + 0.9) / 1.8)
            r = 15.0 * (1.0 - grad_t) + 13.0 * grad_t
            g = 38.0 * (1.0 - grad_t) + 148.0 * grad_t
            b = 86.0 * (1.0 - grad_t) + 136.0 * grad_t

            # Inner subtle bright rim highlight
            rim = _smoothstep(-aa * 3.5, -aa * 1.2, d) * (1.0 - _smoothstep(-aa * 1.2, aa * 0.5, d))
            r = r * (1.0 - 0.35 * rim) + 94.0 * (0.35 * rim)
            g = g * (1.0 - 0.35 * rim) + 234.0 * (0.35 * rim)
            b = b * (1.0 - 0.35 * rim) + 212.0 * (0.35 * rim)

            # Crisp white checkmark inside the shield
            d1 = _dist_point_to_segment(nx, ny, -0.32, 0.04, -0.07, 0.30)
            d2 = _dist_point_to_segment(nx, ny, -0.07, 0.30, 0.36, -0.22)
            check_d = min(d1, d2)
            stroke_r = 0.11 if size >= 48 else 0.14
            check_alpha = 1.0 - _smoothstep(stroke_r - aa * 0.9, stroke_r + aa * 0.9, check_d)

            if check_alpha > 0.0:
                r = r * (1.0 - check_alpha) + 255.0 * check_alpha
                g = g * (1.0 - check_alpha) + 255.0 * check_alpha
                b = b * (1.0 - check_alpha) + 255.0 * check_alpha

            idx = (y * size + x) * 4
            buf[idx] = int(_clamp(r / 255.0) * 255)
            buf[idx + 1] = int(_clamp(g / 255.0) * 255)
            buf[idx + 2] = int(_clamp(b / 255.0) * 255)
            buf[idx + 3] = int(_clamp(alpha) * 255)

    return bytes(buf)


def main() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    icons_dir = os.path.join(root, "extension", "assets", "icons")
    for size in (16, 48, 128):
        out_path = os.path.join(icons_dir, f"icon{size}.png")
        rgba = render_shield_icon(size)
        write_png(out_path, size, size, rgba)
        print(f"Generated {out_path} ({size}x{size})")


if __name__ == "__main__":
    main()
