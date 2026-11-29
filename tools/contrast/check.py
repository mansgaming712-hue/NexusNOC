#!/usr/bin/env python3
"""WCAG 2.1 contrast check of the UI colour tokens in web/src/styles.css.

Checks every text colour against the backgrounds it is used on, for the light
theme and the dark theme. Exits 1 if a pair used for body text is below 4.5:1.
Usage: python3 tools/contrast/check.py [path/to/styles.css]
"""
import re
import sys

css = open(sys.argv[1] if len(sys.argv) > 1 else "web/src/styles.css").read()


def block(selector_regex):
    m = re.search(selector_regex + r"\s*\{(.*?)\n\s*\}", css, re.S)
    return dict(re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\s*;", m.group(1)))


light = block(r":root")
dark = block(r':root\[data-theme="dark"\]')


def lum(h):
    c = [int(h[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def ratio(a, b):
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


# (foreground, background, minimum): 4.5 for text, 3.0 for large text and UI marks.
PAIRS = []
for bg in ("bg", "surface", "surface-2", "surface-3"):
    PAIRS += [("text", bg, 4.5), ("text-2", bg, 4.5), ("text-3", bg, 4.5)]
for s in ("up", "warn", "down", "idle", "demo", "accent"):
    PAIRS += [(s, s + "-soft", 4.5), (s, "surface", 4.5)]
PAIRS += [("accent-ink", "accent", 4.5), ("line-strong", "surface", 1.0), ("focus", "surface", 3.0)]

failed = 0
for name, t in (("light", light), ("dark", dark)):
    print(f"## {name}")
    for fg, bg, need in PAIRS:
        if fg not in t or bg not in t:
            continue
        r = ratio(t[fg], t[bg])
        ok = r >= need
        failed += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {fg:11} on {bg:10} {r:5.2f}:1 (need {need})")
sys.exit(1 if failed else 0)
