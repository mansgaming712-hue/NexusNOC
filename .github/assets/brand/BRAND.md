# NexusNOC brand guide

## Name

**NexusNOC**, one word, capital N and NOC. "NOC" is a network operations centre. Don't write "Nexus NOC", "Nexusnoc" or
"NEXUSNOC" in prose (the environment variable prefix `NEXUSNOC_` is the exception).

## Mark

The symbol is an **N drawn as a path between two nodes**: a measured route from one point to another. The node colour
marks the endpoints; the stroke between them is the path. It is drawn on a rounded square tile.

| File | Use |
|---|---|
| `symbol.svg`, `symbol.png` (512 px) | App icon, avatar, small spaces. Dark tile |
| `symbol-light.svg` | Symbol on light backgrounds |
| `favicon.svg` | Browser tab; also `web/public/favicon.svg` |
| `logo.svg` / `logo.png`, `logo-dark.svg` / `logo-dark.png` (244 × 64, PNG at 2×) | Symbol and wordmark. `logo` for light backgrounds, `logo-dark` for dark ones |
| `wordmark.svg`, `wordmark-dark.svg` | Name only, where the symbol already appears |
| `social-preview.png` (1280 × 640), `social-preview-light.png` | GitHub social preview (upload in the repository settings) |
| `banner.png`, `banner-light.png` (1280 × 320) | README or release headers, posts |

Keep clear space around the mark of at least the radius of one node on the tile. Don't recolour, stretch, rotate, add
effects to, or redraw the symbol.

## Colour

| Token | Hex | Use |
|---|---|---|
| Ink | `#12161c` | Dark backgrounds, symbol tile |
| Node | `#2fb59a` | The two nodes, highlights in dark artwork |
| Accent | `#127a66` | "NOC" and accents on light backgrounds (contrast 5.25:1 on white, passes WCAG AA for normal text) |
| Accent, dark mode | `#3cc3a5` | "NOC" and accents on dark backgrounds (8.24:1 on Ink) |

Status colours in the product (up, degraded, down) are separate from the brand and always come with a text label, so
colour is never the only signal.

## Type

Inter (SIL Open Font License) for the wordmark and artwork, falling back to the system UI font. The web UI uses the
system font stack and loads no web fonts, to keep its strict Content-Security-Policy and to work offline. The SVGs keep
live text, so they render with the viewer's Inter or the fallback; use the PNGs where exact rendering matters.

## Voice

Plain, specific and checkable. Say what NexusNOC measured and how, and say what it doesn't do. No superlatives,
invented numbers, testimonials, star counts or certifications. Prefer "shows a gap when nothing was measured" over
"enterprise-grade accuracy".

## Imagery

Screenshots and demo recordings come only from the real application, preferably the labelled demo
(`docker compose --profile demo up`), with the demo label visible. No mock-ups presented as the product.
