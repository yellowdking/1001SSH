#!/usr/bin/env python3
"""Generates 1024x1024 appicon.png and multi-size Windows icon.ico using Python stdlib only."""
from __future__ import annotations

import math
import os
import struct
import zlib

APPICON_SIZE = 1024
ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)

# Exact 0..100 vector paths matching BrandIcon.tsx, favicon.svg, and Android Adaptive Icon:
# Outer wavy rounded quadrilateral:
# M 27,15 C 42,11 58,19 74,15 C 84,13 89,20 87,31 C 84,46 90,59 86,73 C 84,83 77,88 66,86
#        C 52,83 39,89 25,85 C 15,83 11,76 13,65 C 16,51 10,38 14,26 C 16,18 20,16 27,15 Z
OUTER_CUBICS = (
    ((27.0, 15.0), (42.0, 11.0), (58.0, 19.0), (74.0, 15.0)),
    ((74.0, 15.0), (84.0, 13.0), (89.0, 20.0), (87.0, 31.0)),
    ((87.0, 31.0), (84.0, 46.0), (90.0, 59.0), (86.0, 73.0)),
    ((86.0, 73.0), (84.0, 83.0), (77.0, 88.0), (66.0, 86.0)),
    ((66.0, 86.0), (52.0, 83.0), (39.0, 89.0), (25.0, 85.0)),
    ((25.0, 85.0), (15.0, 83.0), (11.0, 76.0), (13.0, 65.0)),
    ((13.0, 65.0), (16.0, 51.0), (10.0, 38.0), (14.0, 26.0)),
    ((14.0, 26.0), (16.0, 18.0), (20.0, 16.0), (27.0, 15.0)),
)

# Inner > prompt: M 31,39 Q 41,45 48,51 Q 40,57 31,64
CHEVRON_QUADS = (
    ((31.0, 39.0), (41.0, 45.0), (48.0, 51.0)),
    ((48.0, 51.0), (40.0, 57.0), (31.0, 64.0)),
)

# Inner _ underscore: M 54,64 Q 62,62.5 70,64.5
UNDERSCORE_QUADS = (
    ((54.0, 64.0), (62.0, 62.5), (70.0, 64.5)),
)


def _sample_cubic(p0, p1, p2, p3, steps: int = 24):
    pts = []
    for i in range(steps):
        t = i / steps
        mt = 1.0 - t
        mt2 = mt * mt
        t2 = t * t
        a = mt2 * mt
        b = 3.0 * mt2 * t
        c = 3.0 * mt * t2
        d = t2 * t
        pts.append((
            a * p0[0] + b * p1[0] + c * p2[0] + d * p3[0],
            a * p0[1] + b * p1[1] + c * p2[1] + d * p3[1],
        ))
    return pts


def _sample_quad_chain(quads, steps: int = 18):
    pts = []
    for idx, (p0, p1, p2) in enumerate(quads):
        start = 0 if idx == 0 else 1
        for i in range(start, steps + 1):
            t = i / steps
            mt = 1.0 - t
            pts.append((
                mt * mt * p0[0] + 2.0 * mt * t * p1[0] + t * t * p2[0],
                mt * mt * p0[1] + 2.0 * mt * t * p1[1] + t * t * p2[1],
            ))
    return pts


def _build_segments(pts, closed: bool):
    segs = []
    n = len(pts)
    limit = n if closed else n - 1
    for i in range(limit):
        ax, ay = pts[i]
        bx, by = pts[(i + 1) % n]
        dx = bx - ax
        dy = by - ay
        len2 = dx * dx + dy * dy
        if len2 <= 1e-12:
            continue
        segs.append((ax, ay, bx, by, dx, dy, 1.0 / len2, min(ax, bx), max(ax, bx), min(ay, by), max(ay, by)))
    return segs


def _min_dist_segs(px: float, py: float, segs, pad: float) -> float:
    best2 = 1e18
    for ax, ay, bx, by, dx, dy, inv_len2, minx, maxx, miny, maxy in segs:
        if px < minx - pad or px > maxx + pad or py < miny - pad or py > maxy + pad:
            continue
        t = ((px - ax) * dx + (py - ay) * dy) * inv_len2
        if t < 0.0:
            t = 0.0
        elif t > 1.0:
            t = 1.0
        cx = ax + t * dx - px
        cy = ay + t * dy - py
        d2 = cx * cx + cy * cy
        if d2 < best2:
            best2 = d2
    return math.sqrt(best2)


def _point_in_poly(px: float, py: float, poly) -> bool:
    inside = False
    j = len(poly) - 1
    for i, (xi, yi) in enumerate(poly):
        xj, yj = poly[j]
        if (yi > py) != (yj > py):
            x_int = (xj - xi) * (py - yi) / (yj - yi) + xi
            if px < x_int:
                inside = not inside
        j = i
    return inside


def _blend(dst: tuple[float, float, float], src: tuple[int, int, int], cov: float) -> tuple[float, float, float]:
    if cov <= 0.0:
        return dst
    if cov >= 1.0:
        return float(src[0]), float(src[1]), float(src[2])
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


def make_png(size: int) -> bytes:
    outer_pts = []
    for cub in OUTER_CUBICS:
        outer_pts.extend(_sample_cubic(*cub, steps=20))
    outer_segs = _build_segments(outer_pts, closed=True)
    chev_segs = _build_segments(_sample_quad_chain(CHEVRON_QUADS, steps=16), closed=False)
    under_segs = _build_segments(_sample_quad_chain(UNDERSCORE_QUADS, steps=12), closed=False)

    # Map 0..100 design space slightly inset into the rounded app tile so the wavy outline breathes cleanly
    scale = 100.0 / size
    aa = max(1.0 * scale, 0.25)
    stroke_r = 4.25  # strokeWidth = 8.5 in 0..100 units

    # Rounded square tile geometry in 0..100 space
    tile_half = 28.0
    tile_corner = 20.0
    tile_aa = 1.15 * scale

    col_fill = (225, 233, 235)      # #E1E9EB frosted jade-ice fill
    col_stroke = (26, 110, 114)     # #1A6E72 glacier jade
    col_chev = (19, 32, 36)         # #132024 obsidian-jade ink
    col_under = (26, 110, 114)      # #1A6E72 glacier jade

    outer_pad = stroke_r + aa + 1.0
    glyph_pad = stroke_r + aa + 1.0

    rows = []
    hypot = math.hypot
    for y in range(size):
        py = (y + 0.5) * scale
        row = bytearray([0])
        dy = abs(py - 50.0) - tile_half
        dy_pos = dy if dy > 0.0 else 0.0
        t_y = py * 0.01

        # Precompute horizontal scanline crossings for inside-outer-poly test
        crossings = []
        n = len(outer_pts)
        j = n - 1
        for i in range(n):
            xi, yi = outer_pts[i]
            xj, yj = outer_pts[j]
            if (yi > py) != (yj > py):
                crossings.append((xj - xi) * (py - yi) / (yj - yi) + xi)
            j = i
        crossings.sort()

        # Quick row Y bounds for outer/glyph checks
        in_outer_y = 7.0 <= py <= 93.0
        in_glyph_y = 32.0 <= py <= 72.0

        for x in range(size):
            px = (x + 0.5) * scale
            dx = abs(px - 50.0) - tile_half
            dx_pos = dx if dx > 0.0 else 0.0
            max_d = dx if dx > dy else dy
            tile_dist = hypot(dx_pos, dy_pos) + (max_d if max_d < 0.0 else 0.0) - tile_corner

            if tile_dist >= tile_aa:
                row.extend((0, 0, 0, 0))
                continue

            alpha_f = 1.0 if tile_dist <= -tile_aa else 0.5 - tile_dist / (2.0 * tile_aa)
            alpha = max(0, min(255, int(round(alpha_f * 255.0))))

            # Soft frosted jade-ice gradient tile background (#D7E1E3 -> #BCCAD0)
            grad_t = max(0.0, min(1.0, 0.55 * (px * 0.01) + 0.45 * t_y))
            bg_r = 215.0 + (188.0 - 215.0) * grad_t
            bg_g = 225.0 + (202.0 - 225.0) * grad_t
            bg_b = 227.0 + (208.0 - 227.0) * grad_t
            # Subtle upper-left specular mist highlight
            mist = max(0.0, 1.0 - hypot((px - 30.0) * 0.018, (py - 26.0) * 0.018))
            if mist > 0.0:
                bg_r = min(240.0, bg_r + mist * 12.0)
                bg_g = min(245.0, bg_g + mist * 12.0)
                bg_b = min(246.0, bg_b + mist * 10.0)
            rgb = (bg_r, bg_g, bg_b)

            if in_outer_y and 6.0 <= px <= 94.0:
                d_edge = _min_dist_segs(px, py, outer_segs, outer_pad)
                # Fast inside check using precomputed scanline crossings
                inside = False
                for cx_val in crossings:
                    if px < cx_val:
                        break
                    inside = not inside

                # 1. Fill interior of outer wavy quad
                signed_fill = -d_edge if inside else d_edge
                cov_fill = _cov_from_sdf(signed_fill, aa)
                if cov_fill > 0.0:
                    rgb = _blend(rgb, col_fill, cov_fill * 0.88)

                # 2. Outer thick glacier-jade wavy border
                if d_edge <= outer_pad:
                    cov_stroke = _cov_from_sdf(d_edge - stroke_r, aa)
                    if cov_stroke > 0.0:
                        rgb = _blend(rgb, col_stroke, cov_stroke)

                # 3. Inner > and _ glyphs
                if in_glyph_y and 24.0 <= px <= 78.0:
                    if px <= 56.0:
                        d_chev = _min_dist_segs(px, py, chev_segs, glyph_pad)
                        cov_chev = _cov_from_sdf(d_chev - stroke_r, aa)
                        if cov_chev > 0.0:
                            rgb = _blend(rgb, col_chev, cov_chev)
                    if px >= 47.0 and py >= 55.0:
                        d_under = _min_dist_segs(px, py, under_segs, glyph_pad)
                        cov_under = _cov_from_sdf(d_under - stroke_r, aa)
                        if cov_under > 0.0:
                            rgb = _blend(rgb, col_under, cov_under)

            # Subtle inner rim highlight on the tile border
            if -2.4 * scale <= tile_dist <= 0.0:
                rim_cov = 0.28 * (1.0 + tile_dist / (2.4 * scale))
                rgb = _blend(rgb, (242, 247, 248), rim_cov)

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


def make_ico(sizes: tuple[int, ...] = ICO_SIZES, prebuilt: dict[int, bytes] | None = None) -> bytes:
    """Build a multi-size PNG-in-ICO container."""
    frames: list[tuple[int, bytes]] = []
    for sz in sizes:
        if not (1 <= sz <= 256):
            raise ValueError(f"Unsupported ICO frame size: {sz}")
        png_bytes = prebuilt[sz] if (prebuilt and sz in prebuilt) else make_png(sz)
        frames.append((sz, png_bytes))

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
    png_app = make_png(APPICON_SIZE)
    with open(os.path.join(root, "build", "appicon.png"), "wb") as f:
        f.write(png_app)

    ico_bytes = make_ico(ICO_SIZES)
    with open(os.path.join(root, "build", "windows", "icon.ico"), "wb") as f:
        f.write(ico_bytes)
    print(f"Generated {APPICON_SIZE}x{APPICON_SIZE} build/appicon.png and multi-size build/windows/icon.ico ({', '.join(str(s) for s in ICO_SIZES)}px)")


if __name__ == "__main__":
    main()
