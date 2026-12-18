# Design

PackSentry's interface is built on one idea: **Package Facts**, the facts panel printed on food and medicine packs.

## Colour

Flat colour owns whole regions. Nothing is tinted, shaded or blended.

| Role | Value | Text on it |
| --- | --- | --- |
| Pack (home, scanning) | `#2536ef` | `#ffffff` |
| Looks clean | `#25b869` | `#04140b` |
| Worth a look | `#ffc929` | `#1a1300` |
| Suspicious | `#ff8736` | `#1c0a00` |
| Dangerous, critical | `#c8281c` | `#ffffff` |
| Ink | `#0b0d1a` | `#ffffff` |
| Ground | `#eff0f7` | ink |
| Surface (label, scan bar) | `#ffffff` | ink |
| Muted text | `#474b61` | |

The field at the top of every screen takes the pack colour, or the verdict's colour on a report. Verdict colours also fill score chips, severity tags and the score bands. One light theme only.

## Type

- **Libre Franklin** (self-hosted, variable). Black (900) for headlines, scores and label titles; 700 to 800 for names and buttons; 400 to 500 for text.
- **Geist Mono** for code, file paths and version numbers only.
- Headlines: tracking -0.035em, line-height near 1. Body: 15px, line-height 1.5.

## Shape and rules

- Square corners everywhere. No shadows, gradients or blur.
- Sections on the ground open with a 2px ink rule; rows are separated by a 1px rule.
- Buttons: 2px outline in the current text colour, filled on hover. The Scan button is solid ink.

## The label

White, 2px black border, black text. A Black title, a 12px bar, right-aligned bold values, 1px rules between rows, a 5px bar before the footnote, and a barcode drawn from the scan's id, name and version. On a report each rule row jumps to its finding.

## Layout

- Page width 1240px with 32px gutters (24px on tablets, 16px on phones).
- Home: headline and scan bar on the left, the label on the right, both inside the blue field.
- Report: name on the left and the score on the right inside the verdict field, the 0 to 100 scale across its foot; findings on the left and the label on the right below.
- Under 1000px everything is one column and the label comes before the findings.
- Under 640px a fixed bottom bar holds New scan and History, controls are at least 44px tall, and the score leads the report.

## Motion

The field changes colour over 450ms when a report opens, and the score counts up once. The scanning state sweeps a barcode. All of it stops under `prefers-reduced-motion`.
