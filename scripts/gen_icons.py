#!/usr/bin/env python3
"""Generates 1024x1024 appicon.png and multi-size Windows icon.ico (layered midnight-sapphire)."""
from __future__ import annotations

import math
import os
import struct
import zlib

APPICON_SIZE = 1024
ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)

CHEVRON_SEGS = (
    ((30.0, 39.0), (46.0, 50.0)),
    ((46.0, 50.0), (30.0, 61.0)),
)
UNDERSCORE_SEGS = (
    ((54.0, 61.0), (70.0, 61.0)),
)


def _dist_to_seg(px: float, py: float, a: tuple[float, float], b: tuple[float, float]) -> float:
    ax, ay = a
    bx, by = b
    dx = bx - ax
    dy = by - ay
    len2 = dx * dx + dy * dy
    if len2 <= 1e-12:
        return math.hypot(px - ax, py - ay)
    t = ((px - ax) * dx + (py - ay) * dy) / len2
    if t < 0.0:
        t = 0.0
    elif t > 1.0:
        t = 1.0
    return math.hypot(ax + t * dx - px, ay + t * dy - py)


def _rounded_rect_sdf(px: float, py: float, cx: float, cy: float, half_w: float, half_h: float, r: float) -> float:
    dx = abs(px - cx) - (half_w - r)
    dy = abs(py - cy) - (half_h - r)
    dx_pos = dx if dx > 0.0 else 0.0
    dy_pos = dy if dy > 0.0 else 0.0
    inside = dx if dx > dy else dy
    return math.hypot(dx_pos, dy_pos) + (inside if inside < 0.0 else 0.0) - r


def _blend(dst: tuple[float, float, float], src: tuple[float, float, float], cov: float) -> tuple[float, float, float]:
    if cov <= 0.0:
        return dst
    if cov >= 1.0:
        return src
    inv = 1.0 - cov
    return (
        dst[0] * inv + src[0] * cov,
        dst[1] * inv + src[1] * cov,
        dst[2] * inv + src[2] * cov,
    )


def _cov_from_sdf(sdf: float, aa: float) -> float:
    if sdf <= -aa:
        return 1.0
    if sdf >= aa:
        return 0.0
    return 0.5 - sdf / (2.0 * aa)


def _lerp_rgb(c0: tuple[float, float, float], c1: tuple[float, float, float], t: float) -> tuple[float, float, float]:
    if t <= 0.0:
        return c0
    if t >= 1.0:
        return c1
    return (
        c0[0] + (c1[0] - c0[0]) * t,
        c0[1] + (c1[1] - c0[1]) * t,
        c0[2] + (c1[2] - c0[2]) * t,
    )


def make_png(size: int) -> bytes:
    scale = 100.0 / size
    aa = max(0.95 * scale, 0.25)
    tile_aa = max(1.1 * scale, 0.35)
    stroke_r = 4.2

    c_top = (30.0, 64.0, 140.0)       # #1E408C deep sapphire
    c_mid = (18.0, 36.0, 82.0)        # #122452 midnight navy
    c_bot = (9.0, 17.0, 36.0)         # #091124 deep abyss
    c_sky = (56.0, 189.0, 248.0)      # #38BDF8 cerulean atmospheric bloom
    c_royal = (59.0, 130.0, 246.0)    # #3B82F6 royal bounce
    c_obsidian = (6.0, 11.0, 22.0)    # #060B16 recessed terminal well
    c_rim_hi = (147.0, 197.0, 253.0)  # #93C5FD glass rim highlight
    c_rim_lo = (30.0, 58.0, 138.0)    # #1E3A8A deep rim
    c_bevel_hi = (96.0, 165.0, 250.0) # #60A5FA inner bevel top
    c_bevel_lo = (30.0, 58.0, 138.0)  # #1E3A8A inner bevel bottom
    c_plat_hi = (244.0, 248.0, 252.0) # #F4F8FC chevron top
    c_plat_lo = (203.0, 213.0, 225.0) # #CBD5E1 chevron bottom
    c_shadow = (3.0, 7.0, 18.0)

    hypot = math.hypot
    rows = []
    rim_w = max(2.2 * scale, 1.35)
    inner_border_r = 0.9

    for y in range(size):
        py = (y + 0.5) * scale
        t_y = py * 0.01
        row = bytearray([0])

        for x in range(size):
            px = (x + 0.5) * scale
            tile_dist = _rounded_rect_sdf(px, py, 50.0, 50.0, 48.0, 48.0, 20.0)
            if tile_dist >= tile_aa:
                row.extend((0, 0, 0, 0))
                continue

            alpha_f = _cov_from_sdf(tile_dist, tile_aa)
            alpha = max(0, min(255, int(round(alpha_f * 255.0))))

            # Layered diagonal sapphire gradient
            diag = max(0.0, min(1.0, 0.45 * (px * 0.01) + 0.55 * t_y))
            if diag < 0.5:
                rgb = _lerp_rgb(c_top, c_mid, diag * 2.0)
            else:
                rgb = _lerp_rgb(c_mid, c_bot, (diag - 0.5) * 2.0)

            # Upper-left cerulean bloom & lower-right royal bounce for rich optical depth
            d_bloom = hypot((px - 26.0) / 48.0, (py - 20.0) / 42.0)
            if d_bloom < 1.0:
                b = (1.0 - d_bloom) ** 1.8 * 0.28
                rgb = _blend(rgb, c_sky, b)

            d_bounce = hypot((px - 80.0) / 44.0, (py - 82.0) / 42.0)
            if d_bounce < 1.0:
                b2 = (1.0 - d_bounce) ** 1.8 * 0.16
                rgb = _blend(rgb, c_royal, b2)

            # Recessed smoked-obsidian inner terminal frame (68x62, r=14)
            inner_sdf = _rounded_rect_sdf(px, py, 50.0, 50.0, 34.0, 31.0, 14.0)
            if inner_sdf < aa:
                # Subtle drop shadow inside tile around frame edge
                cov_inner = _cov_from_sdf(inner_sdf, aa)
                rgb = _blend(rgb, c_obsidian, cov_inner * 0.66)
                # Subtle inner top blue sheen inside the well
                if inner_sdf < -1.0 and py < 56.0:
                    well_sheen = max(0.0, 1.0 - (py - 19.0) / 37.0) * 0.06
                    rgb = _blend(rgb, c_bevel_hi, well_sheen * cov_inner)

            # Hairline inner bevel border (brighter at top, deeper at bottom)
            bevel_d = abs(inner_sdf) - inner_border_r
            if bevel_d < aa:
                cov_b = _cov_from_sdf(bevel_d, aa)
                bev_t = max(0.0, min(1.0, (py - 19.0) / 62.0))
                bev_col = _lerp_rgb(c_bevel_hi, c_bevel_lo, bev_t)
                bev_alpha = 0.34 * (1.0 - bev_t) + 0.12 * bev_t
                rgb = _blend(rgb, bev_col, cov_b * bev_alpha)

            # Glyph region
            if 28.0 <= py <= 74.0 and 20.0 <= px <= 80.0:
                # Soft cyan ambient glow around underscore cursor bar
                d_u_glow = _dist_to_seg(px, py, UNDERSCORE_SEGS[0][0], UNDERSCORE_SEGS[0][1])
                if d_u_glow < 17.0:
                    g = ((1.0 - d_u_glow / 17.0) ** 2.2) * 0.32
                    rgb = _blend(rgb, c_sky, g)

                # Subtle dark drop shadow beneath > chevron
                d_cs = min(
                    _dist_to_seg(px, py - 2.0, CHEVRON_SEGS[0][0], CHEVRON_SEGS[0][1]),
                    _dist_to_seg(px, py - 2.0, CHEVRON_SEGS[1][0], CHEVRON_SEGS[1][1]),
                )
                if d_cs < stroke_r + 4.0:
                    cov_cs = _cov_from_sdf(d_cs - stroke_r - 0.8, max(aa, 1.4))
                    rgb = _blend(rgb, c_shadow, cov_cs * 0.48)

                # > chevron with cool platinum vertical gradient
                d_c = min(
                    _dist_to_seg(px, py, CHEVRON_SEGS[0][0], CHEVRON_SEGS[0][1]),
                    _dist_to_seg(px, py, CHEVRON_SEGS[1][0], CHEVRON_SEGS[1][1]),
                )
                if d_c < stroke_r + aa:
                    cov_c = _cov_from_sdf(d_c - stroke_r, aa)
                    chev_col = _lerp_rgb(c_plat_hi, c_plat_lo, max(0.0, min(1.0, (py - 36.0) / 28.0)))
                    rgb = _blend(rgb, chev_col, cov_c)

                # _ underscore cursor bar in vivid glacier-cyan
                d_u = _dist_to_seg(px, py, UNDERSCORE_SEGS[0][0], UNDERSCORE_SEGS[0][1])
                if d_u < stroke_r + aa:
                    cov_u = _cov_from_sdf(d_u - stroke_r, aa)
                    rgb = _blend(rgb, c_sky, cov_u)

            # Top-weighted glass metallic outer rim
            if -rim_w <= tile_dist <= 0.0:
                rim_f = 1.0 + tile_dist / rim_w
                rim_t = max(0.0, min(1.0, 0.55 * (px * 0.01) + 0.45 * t_y))
                rim_col = _lerp_rgb(c_rim_hi, c_rim_lo, rim_t)
                rim_a = (0.34 * (1.0 - rim_t) + 0.14 * rim_t) * rim_f
                rgb = _blend(rgb, rim_col, rim_a)

            row.extend((
                max(0, min(255, int(round(rgb[0])))),
                max(0, min(255, int(round(rgb[1])))),
                max(0, min(255, int(round(rgb[2])))),
                alpha,
            ))
        rows.append(bytes(row))

    raw = b"".join(rows)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def make_ico(sizes: tuple[int, ...] = ICO_SIZES) -> bytes:
    """Build a multi-size PNG-in-ICO container."""
    frames = [(sz, make_png(sz)) for sz in sizes]
    header = struct.pack("<HHH", 0, 1, len(frames))
    entries = []
    offset = 6 + 16 * len(frames)
    for sz, png_bytes in frames:
        dim = 0 if sz == 256 else sz
        entries.append(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png_bytes), offset))
        offset += len(png_bytes)
    return header + b"".join(entries) + b"".join(data for _, data in frames)


def main() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    os.makedirs(os.path.join(root, "build", "windows"), exist_ok=True)
    with open(os.path.join(root, "build", "appicon.png"), "wb") as f:
        f.write(make_png(APPICON_SIZE))
    with open(os.path.join(root, "build", "windows", "icon.ico"), "wb") as f:
        f.write(make_ico(ICO_SIZES))
    print(f"Generated layered midnight-sapphire appicon.png ({APPICON_SIZE}px) and icon.ico ({', '.join(str(s) for s in ICO_SIZES)}px)")


if __name__ == "__main__":
    main()
