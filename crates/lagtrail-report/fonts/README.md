# Fonts of the PDF report

Compiled into the app by `src/pdf.rs` (ADR 023). Copied unchanged from the `typst-assets` crate,
version 0.15.1 (`files/fonts/`), which bundles them for Typst.

| File                          | Font                      | Licence                                               |
| ----------------------------- | ------------------------- | ----------------------------------------------------- |
| `LibertinusSerif-Regular.otf` | Libertinus Serif, regular | SIL Open Font License 1.1 (`OFL-LibertinusSerif.txt`) |
| `LibertinusSerif-Bold.otf`    | Libertinus Serif, bold    | SIL Open Font License 1.1                             |
| `LibertinusSerif-Italic.otf`  | Libertinus Serif, italic  | SIL Open Font License 1.1                             |
| `DejaVuSansMono.ttf`          | DejaVu Sans Mono          | DejaVu fonts licence (`LICENSE-DejaVu.txt`)           |

Both families cover the Polish alphabet. Only these four of the 31 files of `typst-assets` are
used, which keeps about 8 MB of fonts out of the binary.
