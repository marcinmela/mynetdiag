// The PDF report (ADR 023). It reads the finished document from `/report.json`; every value in
// it is plain text, which Typst shows as written (a string is never parsed as markup).

#let doc = json("/report.json")

#set document(title: doc.title, author: (), date: none)
#set page(
  paper: "a4",
  margin: (x: 1.8cm, top: 1.8cm, bottom: 2cm),
  footer: context {
    set text(size: 8pt, fill: luma(90))
    doc.footer
    h(1fr)
    counter(page).display("1 / 1", both: true)
  },
)
// Typst takes the language and the region apart (`pt-BR` → `pt`, `BR`).
#let tag = doc.language.split("-")
#set text(font: "Libertinus Serif", size: 10.5pt, lang: lower(tag.at(0)))
#set text(region: upper(tag.at(1))) if tag.len() > 1 and tag.at(1).len() == 2
#set par(leading: 0.6em)
#show raw: set text(font: "DejaVu Sans Mono", size: 9pt)
#show heading.where(level: 1): set text(size: 19pt)
#show heading.where(level: 2): it => {
  v(0.6em)
  set text(size: 13.5pt)
  it
  v(0.1em)
}

#let accent(kind) = if kind == "problem" {
  rgb("#e03131")
} else if kind == "location" {
  rgb("#f08c00")
} else if kind == "healthy" {
  rgb("#2f9e44")
} else {
  luma(170)
}

#let render-block(b) = {
  if b.type == "paragraph" {
    par(b.text)
  } else if b.type == "list" {
    list(..b.items)
  } else if b.type == "fields" {
    grid(
      columns: (auto, 1fr),
      column-gutter: 1em,
      row-gutter: 0.55em,
      ..b.fields.map(f => (strong(f.label), f.value)).flatten(),
    )
  } else if b.type == "table" {
    set text(size: 8.5pt)
    table(
      columns: b.columns.len(),
      stroke: 0.5pt + luma(180),
      inset: 4pt,
      fill: (x, y) => if y == 0 or x == 0 { luma(242) },
      table.header(..b.columns.map(c => strong(c))),
      ..b.rows.flatten(),
    )
    if b.note != none {
      text(size: 8.5pt, fill: luma(90), b.note)
    }
  } else if b.type == "finding" {
    block(
      stroke: (left: 3pt + accent(b.kind)),
      inset: (left: 8pt, y: 4pt),
      width: 100%,
      breakable: true,
    )[
      #strong(b.title) #h(0.5em) #text(size: 9pt, fill: luma(90), b.level)

      #b.detail
      #if b.evidence.len() > 0 { list(..b.evidence) }
    ]
  }
}

= #doc.title
#text(fill: luma(80), doc.subtitle)

#if doc.anonymizedNote != none {
  block(fill: luma(240), inset: 8pt, radius: 3pt, width: 100%, text(size: 9.5pt, doc.anonymizedNote))
}

#for s in doc.sections {
  heading(level: 2, s.title)
  if s.id == "appendix" {
    // Long lists of values: two columns, smaller.
    set text(size: 8.5pt)
    columns(2, gutter: 1.2em, for b in s.blocks { render-block(b) })
  } else {
    for b in s.blocks {
      render-block(b)
    }
  }
}
