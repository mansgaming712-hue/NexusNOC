#!/usr/bin/env python3
"""Draw the README demo GIF, MP4 and preview PNG from snapshots of a running demo.

Input is the JSON-lines file written by capture.sh: one line per poll, holding the
real /api/v1/overview and /api/v1/mtr/{id} responses of a NexusNOC instance in demo
mode. Every number drawn comes from those responses; nothing is generated here.

The frames are a drawing of the API data, not a screenshot of the web UI, and every
frame says so. Needs Pillow; ffmpeg is used for the MP4 when it is installed.

Usage: render.py SNAPSHOTS.jsonl OUT_DIR [--speed 8]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 720
INK = (18, 22, 28)
PANEL = (27, 33, 41)
LINE = (44, 52, 63)
TEXT = (232, 236, 239)
MUTED = (150, 160, 171)
NODE = (47, 181, 154)
ACCENT = (60, 195, 165)
AMBER = (232, 177, 62)
RED = (232, 96, 86)
STATUS = {"up": NODE, "degraded": AMBER, "down": RED, "pending": MUTED, "paused": MUTED}

FONT_DIRS = ["/usr/share/fonts/opentype/inter", "/usr/share/fonts/truetype/dejavu", "/Library/Fonts", "C:/Windows/Fonts"]


def font(names: list[str], size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for d in FONT_DIRS:
        for n in names:
            p = os.path.join(d, n)
            if os.path.exists(p):
                return ImageFont.truetype(p, size)
    return ImageFont.load_default()


F = {
    "title": font(["Inter-SemiBold.otf", "DejaVuSans-Bold.ttf"], 26),
    "h": font(["Inter-SemiBold.otf", "DejaVuSans-Bold.ttf"], 17),
    "b": font(["Inter-Medium.otf", "DejaVuSans.ttf"], 15),
    "r": font(["Inter-Regular.otf", "DejaVuSans.ttf"], 15),
    "s": font(["Inter-Regular.otf", "DejaVuSans.ttf"], 13),
    "pill": font(["Inter-Bold.otf", "DejaVuSans-Bold.ttf"], 11),
    "mono": font(["DejaVuSansMono.ttf"], 14),
    "big": font(["Inter-SemiBold.otf", "DejaVuSans-Bold.ttf"], 34),
}


def ms(v: float | None) -> str:
    if v is None:
        return "–"
    if v < 1:
        return f"{v * 1000:.0f} µs"
    return f"{v:.1f} ms"


def pill(d: ImageDraw.ImageDraw, x: int, y: int, text: str, color: tuple[int, int, int]) -> int:
    tw = int(d.textlength(text, font=F["pill"]))
    w = tw + 16
    d.rounded_rectangle((x, y, x + w, y + 20), radius=10, fill=tuple(int(c * 0.22) + 10 for c in color), outline=color)
    d.text((x + 8, y + 4), text, font=F["pill"], fill=color)
    return w


def spark(d: ImageDraw.ImageDraw, box: tuple[int, int, int, int], vals: list[float | None], color) -> None:
    x0, y0, x1, y1 = box
    good = [v for v in vals if v is not None]
    d.line((x0, y1, x1, y1), fill=LINE)
    if not good:
        return
    lo, hi = min(good), max(good)
    span = (hi - lo) or max(hi, 0.001)
    n = max(len(vals) - 1, 1)
    pts: list[tuple[float, float]] = []
    for i, v in enumerate(vals):
        x = x0 + (x1 - x0) * i / n
        if v is None:  # failed probe: red tick, break the line
            if len(pts) > 1:
                d.line(pts, fill=color, width=2)
            pts = []
            d.line((x, y0, x, y1), fill=RED, width=2)
            continue
        pts.append((x, y1 - 2 - (y1 - y0 - 4) * (v - lo) / span))
    if len(pts) > 1:
        d.line(pts, fill=color, width=2)
    elif pts:
        d.ellipse((pts[0][0] - 2, pts[0][1] - 2, pts[0][0] + 2, pts[0][1] + 2), fill=color)


def frame(snap: dict, hist: dict[int, list[float | None]], t0: int, speed: int, symbol: Image.Image | None) -> Image.Image:
    ov = snap["overview"]
    img = Image.new("RGB", (W, H), INK)
    d = ImageDraw.Draw(img)

    # Header
    x = 40
    if symbol is not None:
        img.paste(symbol, (x, 26), symbol)
        x += 52
    d.text((x, 30), "Nexus", font=F["title"], fill=TEXT)
    d.text((x + d.textlength("Nexus", font=F["title"]), 30), "NOC", font=F["title"], fill=ACCENT)
    pill(d, x + int(d.textlength("NexusNOC", font=F["title"])) + 14, 36, "DEMO MODE", AMBER)
    ts = datetime.fromtimestamp(ov["generated_at"] / 1000, tz=timezone.utc)
    el = (ov["generated_at"] - t0) / 1000
    right = f"{ts:%H:%M:%S} UTC  ·  t+{el:.0f} s  ·  played back {speed}× faster"
    d.text((W - 40 - d.textlength(right, font=F["s"]), 38), right, font=F["s"], fill=MUTED)

    # Summary tiles
    bs = ov["monitors"]["by_status"]
    tiles = [("Up", bs.get("up", 0), NODE), ("Degraded", bs.get("degraded", 0), AMBER), ("Down", bs.get("down", 0), RED),
             ("Open incidents", len([i for i in ov["incidents"] if i["status"] != "resolved"]), TEXT)]
    tx = 40
    for name, val, col in tiles:
        d.rounded_rectangle((tx, 84, tx + 140, 150), radius=10, fill=PANEL)
        d.text((tx + 14, 92), name, font=F["s"], fill=MUTED)
        d.text((tx + 14, 108), str(val), font=F["big"], fill=col if val else MUTED)
        tx += 152

    # Monitors panel
    px0, py0, px1, py1 = 40, 166, 824, 652
    d.rounded_rectangle((px0, py0, px1, py1), radius=12, fill=PANEL)
    d.text((px0 + 18, py0 + 14), "Monitors", font=F["h"], fill=TEXT)
    hdr = [("Status", px0 + 18), ("Name", px0 + 120), ("Check", px0 + 400), ("Last", px0 + 470), ("Loss", px0 + 560), ("Recent latency", px0 + 630)]
    for h, hx in hdr:
        d.text((hx, py0 + 46), h, font=F["s"], fill=MUTED)
    y = py0 + 70
    for m in sorted(ov["live"], key=lambda m: m["name"]):
        d.line((px0 + 14, y - 6, px1 - 14, y - 6), fill=LINE)
        st = m.get("status", "pending")
        pill(d, px0 + 18, y + 6, st.upper(), STATUS.get(st, MUTED))
        d.text((px0 + 120, y + 7), m["name"][:34], font=F["b"], fill=TEXT)
        d.text((px0 + 400, y + 7), m["kind"].upper(), font=F["s"], fill=MUTED)
        last = m.get("last_rtt_ms") if m.get("last_ok") else None
        d.text((px0 + 470, y + 7), ms(last) if m.get("last_ok") else "failed", font=F["r"], fill=TEXT if m.get("last_ok") else RED)
        loss = (m.get("summary") or {}).get("loss_pct")
        d.text((px0 + 560, y + 7), "–" if loss is None else f"{loss:.1f} %", font=F["r"], fill=RED if loss and loss >= 10 else (AMBER if loss else TEXT))
        spark(d, (px0 + 630, y + 4, px1 - 20, y + 30), hist.get(m["monitor_id"], [])[-40:], STATUS.get(st, NODE))
        y += 50

    # Incidents panel
    qx0, qx1 = 840, 1240
    d.rounded_rectangle((qx0, 166, qx1, 432), radius=12, fill=PANEL)
    d.text((qx0 + 18, 180), "Incidents", font=F["h"], fill=TEXT)
    iy = 214
    inc = [i for i in ov["incidents"] if i["status"] != "resolved"]
    if not inc:
        d.text((qx0 + 18, iy), "No open incidents", font=F["r"], fill=MUTED)
    for i in inc[:3]:
        if iy > 360:
            break
        col = RED if i["severity"] == "critical" else AMBER
        w = pill(d, qx0 + 18, iy, i["severity"].upper(), col)
        lines, cur = [], ""
        for word in i["title"].split():
            nxt = (cur + " " + word).strip()
            if d.textlength(nxt, font=F["s"]) > qx1 - qx0 - 50 - w and cur:
                lines.append(cur)
                cur = word
            else:
                cur = nxt
        lines.append(cur)
        for k, ln in enumerate(lines[:2]):
            d.text((qx0 + 26 + w, iy + 3 + 18 * k), ln, font=F["s"], fill=TEXT)
        age = (ov["generated_at"] - i["opened_at"]) / 1000
        d.text((qx0 + 26 + w, iy + 3 + 18 * min(len(lines), 2)), f"open for {age:.0f} s", font=F["s"], fill=MUTED)
        iy += 26 + 18 * min(len(lines), 2) + 10

    # MTR panel
    d.rounded_rectangle((qx0, 448, qx1, 652), radius=12, fill=PANEL)
    st = (snap.get("mtr") or {}).get("status") or {}
    sn = st.get("snapshot") or {}
    d.text((qx0 + 18, 462), f"Continuous MTR · {st.get('name', '')}", font=F["h"], fill=TEXT)
    d.text((qx0 + 18, 488), f"{sn.get('rounds', 0)} rounds · end-to-end loss {sn.get('end_to_end_loss_pct', 0):.1f} %", font=F["s"], fill=MUTED)
    cols = [("Hop", qx0 + 18), ("Host", qx0 + 60), ("Loss", qx0 + 190), ("Avg", qx0 + 250), ("p95", qx0 + 320)]
    for c, cx in cols:
        d.text((cx, 520), c, font=F["s"], fill=MUTED)
    hy = 544
    for hop in (sn.get("hops") or [])[:2]:
        s = hop.get("summary") or {}
        d.text((qx0 + 18, hy), str(hop["ttl"]), font=F["mono"], fill=TEXT)
        d.text((qx0 + 60, hy), (hop.get("hostname") or hop.get("primary") or "*")[:14], font=F["mono"], fill=TEXT)
        d.text((qx0 + 190, hy), f"{s.get('loss_pct', 0):.1f}%", font=F["mono"], fill=TEXT)
        d.text((qx0 + 250, hy), ms(s.get("avg_ms")), font=F["mono"], fill=TEXT)
        d.text((qx0 + 320, hy), ms(s.get("p95_ms")), font=F["mono"], fill=TEXT)
        hy += 24
    d.text((qx0 + 18, 612), "Loopback lab: one hop. Real paths show every router.", font=F["s"], fill=MUTED)

    # Honesty footer, on every frame
    foot = ("Demo mode: real measurements from NexusNOC's built-in local lab on loopback, drawn from its API. "
            "Not a screenshot of the web UI.")
    d.text((40, 676), foot, font=F["s"], fill=MUTED)
    return img


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshots")
    ap.add_argument("out_dir")
    ap.add_argument("--speed", type=int, default=8, help="playback speed-up versus real time")
    ap.add_argument("--preview", type=float, default=0.4, help="where in the recording the preview PNG is taken (0-1)")
    ap.add_argument("--symbol", default=os.path.join(os.path.dirname(__file__), "../../.github/assets/brand/symbol.png"))
    a = ap.parse_args()

    snaps = [json.loads(line) for line in open(a.snapshots, encoding="utf-8") if line.strip()]
    snaps = [s for s in snaps if isinstance(s.get("overview"), dict) and s["overview"].get("demo") is True]
    if len(snaps) < 2:
        print("need at least two demo-mode snapshots", file=sys.stderr)
        return 1
    symbol = None
    if os.path.exists(a.symbol):
        symbol = Image.open(a.symbol).convert("RGBA").resize((40, 40), Image.LANCZOS)

    os.makedirs(a.out_dir, exist_ok=True)
    t0 = snaps[0]["overview"]["generated_at"]
    interval = (snaps[-1]["overview"]["generated_at"] - t0) / (len(snaps) - 1)
    hist: dict[int, list[float | None]] = {}
    frames: list[Image.Image] = []
    for s in snaps:
        for m in s["overview"]["live"]:
            hist.setdefault(m["monitor_id"], []).append(m.get("last_rtt_ms") if m.get("last_ok") else None)
        frames.append(frame(s, hist, t0, a.speed, symbol))

    dur = max(int(interval / a.speed), 60)
    pal = [f.convert("P", palette=Image.ADAPTIVE, colors=64) for f in frames]
    gif = os.path.join(a.out_dir, "demo.gif")
    pal[0].save(gif, save_all=True, append_images=pal[1:], duration=dur, loop=0, optimize=True)
    frames[min(int(len(frames) * a.preview), len(frames) - 1)].save(os.path.join(a.out_dir, "preview.png"), optimize=True)
    print(f"{len(frames)} frames, {dur} ms each -> {gif}")

    if shutil.which("ffmpeg"):
        with tempfile.TemporaryDirectory() as td:
            for i, f in enumerate(frames):
                f.save(os.path.join(td, f"f{i:04d}.png"))
            fps = 1000 / dur
            mp4 = os.path.join(a.out_dir, "demo.mp4")
            subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-framerate", f"{fps:.3f}", "-i", os.path.join(td, "f%04d.png"),
                            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "30", "-movflags", "+faststart", mp4],
                           check=True, timeout=600)
            print(f"-> {mp4}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
