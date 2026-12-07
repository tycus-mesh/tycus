# /// script
# requires-python = ">=3.11"
# ///
"""Renders the app's icons from icon.svg (needs rsvg-convert).

Writes, next to this file:
- icon.png: the full icon, 1024x1024 (legacy launcher icon and iOS).
- icon_foreground.png: the mark alone on transparent, for the Android
  adaptive icon's foreground (its background is the teal colour; the
  generator insets it to the adaptive icon's safe zone).
And into the Android res directories:
- drawable-*/ic_stat_tycus.png: the notification small icon, the mark in
  white on transparent (Android draws only its alpha).

See README.md here for the whole regeneration.
"""

import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
RES = HERE.parent.parent / "android" / "app" / "src" / "main" / "res"
SOURCE = (HERE / "icon.svg").read_text()

# Notification icons are 24 dp; the mark fills most of it.
NOTIFICATION_PX = {"mdpi": 24, "hdpi": 36, "xhdpi": 48, "xxhdpi": 72, "xxxhdpi": 96}


def variant(scale: float, monochrome_white: bool = False) -> str:
    """The source without its background, the mark scaled about the centre."""
    svg = re.sub(r'<rect id="background"[^>]*/>', "", SOURCE)
    if svg == SOURCE:
        raise SystemExit('icon.svg needs a <rect id="background" .../>')
    if monochrome_white:
        svg = re.sub(r'fill="#[0-9a-fA-F]{6}"', 'fill="#ffffff"', svg)
    t = f'transform="translate(512 512) scale({scale}) translate(-512 -512)"'
    return svg.replace('<g id="mark"', f'<g id="mark" {t}', 1)


def render(svg: str, px: int, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["rsvg-convert", "-w", str(px), "-h", str(px), "-o", str(out)],
        input=svg.encode(),
        check=True,
    )
    print(out)


render(SOURCE, 1024, HERE / "icon.png")
render(variant(1.0), 1024, HERE / "icon_foreground.png")
for density, px in NOTIFICATION_PX.items():
    render(
        variant(1.45, monochrome_white=True),
        px,
        RES / f"drawable-{density}" / "ic_stat_tycus.png",
    )
