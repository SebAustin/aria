"""Generate ARIA's required binary assets (deterministic, no network).

Produces:
  * aria/static/appIcon.png      36x36  (AppInspect hard requirement)
  * aria/static/appIcon_2x.png   72x72  (AppInspect hard requirement)
  * architecture_diagram.png     repo-root diagram (submission hard gate)
  * aria/architecture_diagram.png  copy inside the app

Run:  python scripts/gen_assets.py
"""
from __future__ import annotations

import os

from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

NAVY = (13, 24, 41)
STEEL = (31, 41, 51)
ACCENT = (92, 192, 92)
CYAN = (127, 209, 255)
AMBER = (245, 165, 36)
RED = (229, 72, 77)
WHITE = (240, 244, 248)
GREY = (154, 160, 166)


def _font(size: int, bold: bool = False):
    candidates = [
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf" if bold
        else "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        "/Library/Fonts/Arial.ttf",
    ]
    for path in candidates:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                continue
    return ImageFont.load_default()


# ── App icons (shield monogram) ──────────────────────────────────────────────
def _shield(size: int) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    m = size * 0.1
    w = size - 2 * m
    top = m
    pts = [
        (m, top),
        (m + w, top),
        (m + w, top + w * 0.55),
        (m + w / 2, size - m),
        (m, top + w * 0.55),
    ]
    d.polygon(pts, fill=NAVY, outline=ACCENT)
    # "A" monogram
    f = _font(int(size * 0.55), bold=True)
    text = "A"
    bbox = d.textbbox((0, 0), text, font=f)
    tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    d.text(((size - tw) / 2 - bbox[0], (size - th) / 2 - bbox[1] - size * 0.05),
           text, font=f, fill=ACCENT)
    return img


def gen_icons() -> None:
    static = os.path.join(ROOT, "aria", "static")
    os.makedirs(static, exist_ok=True)
    _shield(36).save(os.path.join(static, "appIcon.png"))
    _shield(72).save(os.path.join(static, "appIcon_2x.png"))
    # AppInspect also accepts appIconAlt variants; provide them for completeness.
    _shield(36).save(os.path.join(static, "appIconAlt.png"))
    _shield(72).save(os.path.join(static, "appIconAlt_2x.png"))
    print("  app icons → aria/static/appIcon*.png")


# ── Architecture diagram ─────────────────────────────────────────────────────
def _box(d, xy, fill, title, lines, title_color=WHITE):
    x0, y0, x1, y1 = xy
    d.rounded_rectangle(xy, radius=10, fill=fill, outline=(70, 84, 100), width=2)
    d.text((x0 + 14, y0 + 12), title, font=_font(19, bold=True), fill=title_color)
    fy = y0 + 42
    for ln in lines:
        d.text((x0 + 14, fy), ln, font=_font(14), fill=GREY)
        fy += 20


def _arrow(d, p0, p1, color=CYAN, label=None):
    d.line([p0, p1], fill=color, width=3)
    # arrowhead
    import math
    ang = math.atan2(p1[1] - p0[1], p1[0] - p0[0])
    L = 11
    for da in (math.radians(150), math.radians(-150)):
        d.line([p1, (p1[0] + L * math.cos(ang + da), p1[1] + L * math.sin(ang + da))],
               fill=color, width=3)
    if label:
        mx, my = (p0[0] + p1[0]) / 2, (p0[1] + p1[1]) / 2
        d.text((mx + 6, my - 18), label, font=_font(12), fill=color)


def gen_diagram() -> None:
    W, H = 1280, 820
    img = Image.new("RGB", (W, H), NAVY)
    d = ImageDraw.Draw(img)

    d.text((40, 28), "ARIA — Autonomous Reconnaissance & Incident Analyst",
           font=_font(28, bold=True), fill=WHITE)
    d.text((40, 66), "LangGraph agent over the Splunk MCP Server · Foundation-Sec · CDTSM",
           font=_font(16), fill=CYAN)

    # User input
    _box(d, (40, 110, 360, 180), STEEL, "User / Alert",
         ['Paste SPL: "investigate sid=12345"', "Streamlit UI  ·  FastAPI /investigate"])

    # Agent service band
    d.rounded_rectangle((40, 210, 1240, 470), radius=14, outline=ACCENT, width=2)
    d.text((56, 222), "ARIA Agent Service — FastAPI + LangGraph StateGraph (localhost:8000)",
           font=_font(17, bold=True), fill=ACCENT)

    _box(d, (70, 262, 410, 440), (18, 30, 48), "① Collector",
         ["MCP tools:", "• splunk_run_query", "• splunk_get_metadata",
          "• splunk_run_saved_search", "→ raw notable events"], title_color=CYAN)
    _box(d, (470, 262, 810, 440), (18, 30, 48), "② Analyst",
         ["SPL via MCP:", "| ai provider=Splunk", "  model=foundation-sec-1.1-8b",
          "→ severity, MITRE TTPs,", "   CVSS, rationale, action"], title_color=AMBER)
    _box(d, (870, 262, 1210, 440), (18, 30, 48), "③ Forecaster",
         ["SPL via MCP:", "| apply CDTSM", "  (5-min byte buckets)",
          "→ network anomaly flag"], title_color=RED)

    _arrow(d, (410, 351), (470, 351))
    _arrow(d, (810, 351), (870, 351))

    # MCP link
    _arrow(d, (640, 470), (640, 540), color=ACCENT, label="MCP over HTTPS · encrypted Bearer token")

    # Splunk box
    _box(d, (40, 545, 1240, 720), (10, 20, 36),
         "Splunk Enterprise 9.4  (localhost:8089)",
         ["├─ MCP Server App 7931 (v1.1.3)",
          "├─ AI Toolkit 5.7.3  —  Foundation-Sec + Cisco CDTSM enabled",
          "├─ index=notable     (BOTS v3-style notable events)",
          "└─ index=net_traffic (synthetic 5-min egress metrics)"],
         title_color=WHITE)

    d.text((40, 740), "CI/CD: GitHub Actions → splunk/appinspect-cli-action (tags: cloud, future) → 0 failures",
           font=_font(14), fill=GREY)
    d.text((40, 766), "Open source · MIT License",
           font=_font(13), fill=ACCENT)

    out_root = os.path.join(ROOT, "architecture_diagram.png")
    img.save(out_root)
    img.save(os.path.join(ROOT, "aria", "architecture_diagram.png"))
    print("  architecture_diagram.png → repo root + aria/")


if __name__ == "__main__":
    print("Generating ARIA assets:")
    gen_icons()
    gen_diagram()
    print("Done.")
