# Bundled fonts — notice

The TTF files in this directory are vendored into the repo so the PDF
report generator (`scanner/pdfreport.py`) never downloads fonts at
runtime:

| File | Family | Used for |
|---|---|---|
| `NotoNaskhArabic-Regular.ttf` | Noto Naskh Arabic | Arabic text (regular) |
| `NotoNaskhArabic-Bold.ttf` | Noto Naskh Arabic | Arabic text (bold) |
| `NotoSans-Regular.ttf` | Noto Sans | Latin text, digits in Latin runs, symbols |
| `NotoSans-Bold.ttf` | Noto Sans | Latin text (bold) |

Both families are part of Google's Noto fonts project and are licensed
under the **SIL Open Font License, Version 1.1** (OFL-1.1) — free to
use, embed, and redistribute with the software.
Source: https://github.com/notofonts (Noto Naskh Arabic / Noto Sans).
