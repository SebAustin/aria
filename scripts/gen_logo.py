"""Generate ARIA's Devpost logo assets (deterministic, no network).

Produces:
  * assets/logo.png          512x512 square logo (Devpost thumbnail)
  * assets/logo_banner.png   1500x500 horizontal banner (Devpost header)

Run:  python scripts/gen_logo.py
"""
from __future__ import annotations

import math
import os

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "assets")
os.makedirs(OUT, exist_ok=True)

NAVY = (11, 18, 32)
NAVY2 = (17, 28, 48)
GREEN = (70, 200, 120)
CYAN = (127, 209, 255)
WHITE = (240, 244, 248)
GREY = (150, 160, 175)


def _font(size: int, bold: bool = True):
    for path in [
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf" if bold
        else "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/HelveticaNeue.ttc",
        "/Library/Fonts/Arial.ttf",
    ]:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                continue
    return ImageFont.load_default()


def _vgradient(w: int, h: int, top, bottom) -> Image.Image:
    base = Image.new("RGB", (w, h), top)
    d = ImageDraw.Draw(base)
    for y in range(h):
        t = y / max(h - 1, 1)
        d.line([(0, y), (w, y)],
               fill=tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3)))
    return base


def _shield(size: int, scan: bool = True) -> Image.Image:
    """A shield monogram 'A' with a radar-sweep + scanline motif."""
    S = size * 4  # supersample
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = S * 0.08
    w = S - 2 * m
    pts = [
        (m, m),
        (m + w, m),
        (m + w, m + w * 0.52),
        (m + w / 2, S - m),
        (m, m + w * 0.52),
    ]
    d.polygon(pts, fill=NAVY2, outline=GREEN)
    # outline thickness
    for off in range(1, 7):
        d.line(pts + [pts[0]], fill=GREEN, width=off, joint="curve")
    # radar sweep arcs
    cx, cy = S / 2, S * 0.46
    for r in (S * 0.12, S * 0.2, S * 0.28):
        d.arc([cx - r, cy - r, cx + r, cy + r], start=200, end=340,
              fill=(CYAN[0], CYAN[1], CYAN[2], 120), width=3)
    # 'A' monogram
    f = _font(int(S * 0.5), bold=True)
    text = "A"
    bbox = d.textbbox((0, 0), text, font=f)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    d.text((S / 2 - tw / 2 - bbox[0], S * 0.46 - th / 2 - bbox[1]),
           text, font=f, fill=GREEN)
    return img.resize((size, size), Image.LANCZOS)


def gen_square() -> None:
    W = 512
    img = _vgradient(W, W, NAVY2, NAVY)
    d = ImageDraw.Draw(img)
    sh = _shield(300)
    img.paste(sh, ((W - 300) // 2, 36), sh)
    # wordmark
    f = _font(86, bold=True)
    text = "ARIA"
    bbox = d.textbbox((0, 0), text, font=f)
    tw = bbox[2] - bbox[0]
    d.text((W / 2 - tw / 2 - bbox[0], 350), text, font=f, fill=WHITE)
    fs = _font(22, bold=False)
    sub = "AUTONOMOUS SOC ANALYST"
    bbox2 = d.textbbox((0, 0), sub, font=fs)
    d.text((W / 2 - (bbox2[2] - bbox2[0]) / 2, 452), sub, font=fs, fill=CYAN)
    img.save(os.path.join(OUT, "logo.png"))
    print("  assets/logo.png         512x512")


def gen_banner() -> None:
    W, H = 1500, 500
    img = _vgradient(W, H, NAVY2, NAVY)
    d = ImageDraw.Draw(img)
    sh = _shield(360)
    img.paste(sh, (130, (H - 360) // 2), sh)
    x = 560
    d.text((x, 150), "ARIA", font=_font(150, bold=True), fill=WHITE)
    d.text((x + 4, 312), "Autonomous Reconnaissance & Incident Analyst",
           font=_font(34, bold=False), fill=CYAN)
    d.text((x + 4, 360), "Agentic SOC triage on the Splunk MCP Server · Foundation-Sec · CDTSM",
           font=_font(22, bold=False), fill=GREY)
    img.save(os.path.join(OUT, "logo_banner.png"))
    print("  assets/logo_banner.png  1500x500")


if __name__ == "__main__":
    print("Generating ARIA logo assets:")
    gen_square()
    gen_banner()
    print(f"Done → {OUT}")
