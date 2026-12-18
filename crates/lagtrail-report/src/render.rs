//! HTML and Markdown from a [`Document`]. Every text is escaped: a document may come from an
//! imported bundle.

use std::fmt::Write;

use crate::document::{Block, Document};

fn esc_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const STYLE: &str = "body{font-family:-apple-system,'Segoe UI',Roboto,'Noto Sans',sans-serif;\
max-width:60rem;margin:2rem auto;padding:0 1rem;line-height:1.5;color:#1a1b1e}\
h1{margin-bottom:.2rem}.subtitle{color:#555;margin-top:0}\
.note{background:#f1f3f5;padding:.5rem .8rem;border-radius:4px}\
table{border-collapse:collapse;margin:.5rem 0;font-size:.9rem}\
th,td{border:1px solid #ced4da;padding:.3rem .5rem;text-align:left;vertical-align:top}\
th{background:#f1f3f5}dl{display:grid;grid-template-columns:max-content auto;gap:.2rem 1rem}\
dt{font-weight:600}dd{margin:0}.finding{border-left:4px solid #adb5bd;padding:.2rem .8rem;margin:.8rem 0}\
.finding.problem{border-color:#e03131}.finding.location{border-color:#f08c00}\
.finding.healthy{border-color:#2f9e44}.level{color:#555;font-size:.9rem}\
footer{margin-top:2rem;color:#555;font-size:.85rem}";

/// A self-contained HTML page (no scripts, no external resources).
pub fn html(doc: &Document) -> String {
    let mut o = String::new();
    let _ = write!(
        o,
        "<!DOCTYPE html>\n<html lang=\"{}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n\
         <title>{}</title>\n<style>{}</style>\n</head>\n<body>\n",
        esc_html(&doc.language),
        esc_html(&doc.title),
        STYLE
    );
    let _ = writeln!(o, "<h1>{}</h1>", esc_html(&doc.title));
    let _ = writeln!(o, "<p class=\"subtitle\">{}</p>", esc_html(&doc.subtitle));
    if let Some(note) = &doc.anonymized_note {
        let _ = writeln!(o, "<p class=\"note\">{}</p>", esc_html(note));
    }
    for section in &doc.sections {
        let _ = writeln!(o, "<section>\n<h2>{}</h2>", esc_html(&section.title));
        for block in &section.blocks {
            match block {
                Block::Paragraph { text } => {
                    let _ = writeln!(o, "<p>{}</p>", esc_html(text));
                }
                Block::List { items } => {
                    o.push_str("<ul>\n");
                    for i in items {
                        let _ = writeln!(o, "<li>{}</li>", esc_html(i));
                    }
                    o.push_str("</ul>\n");
                }
                Block::Fields { fields } => {
                    o.push_str("<dl>\n");
                    for f in fields {
                        let _ = writeln!(
                            o,
                            "<dt>{}</dt><dd>{}</dd>",
                            esc_html(&f.label),
                            esc_html(&f.value)
                        );
                    }
                    o.push_str("</dl>\n");
                }
                Block::Table {
                    columns,
                    rows,
                    note,
                } => {
                    o.push_str("<table>\n<thead><tr>");
                    for c in columns {
                        let _ = write!(o, "<th>{}</th>", esc_html(c));
                    }
                    o.push_str("</tr></thead>\n<tbody>\n");
                    for row in rows {
                        o.push_str("<tr>");
                        for (i, cell) in row.iter().enumerate() {
                            let tag = if i == 0 { "th" } else { "td" };
                            let _ = write!(o, "<{tag}>{}</{tag}>", esc_html(cell));
                        }
                        o.push_str("</tr>\n");
                    }
                    o.push_str("</tbody>\n</table>\n");
                    if let Some(n) = note {
                        let _ = writeln!(o, "<p class=\"level\">{}</p>", esc_html(n));
                    }
                }
                Block::Finding(f) => {
                    let kind: String = f.kind.chars().filter(char::is_ascii_lowercase).collect();
                    let _ = writeln!(
                        o,
                        "<div class=\"finding {kind}\">\n<h3>{}</h3>\n<p class=\"level\">{}</p>\n<p>{}</p>",
                        esc_html(&f.title),
                        esc_html(&f.level),
                        esc_html(&f.detail)
                    );
                    if !f.evidence.is_empty() {
                        o.push_str("<ul>\n");
                        for e in &f.evidence {
                            let _ = writeln!(o, "<li>{}</li>", esc_html(e));
                        }
                        o.push_str("</ul>\n");
                    }
                    o.push_str("</div>\n");
                }
            }
        }
        o.push_str("</section>\n");
    }
    let _ = writeln!(
        o,
        "<footer>{}</footer>\n</body>\n</html>",
        esc_html(&doc.footer)
    );
    o
}

/// Escapes Markdown's syntax, so a text shows as written: inline marks everywhere, block marks
/// at the start of a line.
fn esc_md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (i, c) in s.chars().enumerate() {
        match c {
            '\\' | '`' | '*' | '_' | '[' | ']' | '<' | '>' | '|' | '~' => {
                out.push('\\');
                out.push(c);
            }
            '#' | '+' | '-' | '=' if i == 0 => {
                out.push('\\');
                out.push(c);
            }
            '\n' | '\r' => out.push(' '),
            _ => out.push(c),
        }
    }
    // "1. text" would start a numbered list.
    if let Some(dot) = out.find(". ")
        && dot > 0
        && out[..dot].chars().all(|c| c.is_ascii_digit())
    {
        out.insert(dot, '\\');
    }
    out
}

/// GitHub-flavoured Markdown.
pub fn markdown(doc: &Document) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "# {}\n", esc_md(&doc.title));
    let _ = writeln!(o, "_{}_\n", esc_md(&doc.subtitle));
    if let Some(note) = &doc.anonymized_note {
        let _ = writeln!(o, "> {}\n", esc_md(note));
    }
    for section in &doc.sections {
        let _ = writeln!(o, "## {}\n", esc_md(&section.title));
        for block in &section.blocks {
            match block {
                Block::Paragraph { text } => {
                    let _ = writeln!(o, "{}\n", esc_md(text));
                }
                Block::List { items } => {
                    for i in items {
                        let _ = writeln!(o, "- {}", esc_md(i));
                    }
                    o.push('\n');
                }
                Block::Fields { fields } => {
                    for f in fields {
                        let _ = writeln!(o, "- **{}:** {}", esc_md(&f.label), esc_md(&f.value));
                    }
                    o.push('\n');
                }
                Block::Table {
                    columns,
                    rows,
                    note,
                } => {
                    let line = |cells: &[String]| {
                        format!(
                            "| {} |",
                            cells
                                .iter()
                                .map(|c| esc_md(c))
                                .collect::<Vec<_>>()
                                .join(" | ")
                        )
                    };
                    let _ = writeln!(o, "{}", line(columns));
                    let _ = writeln!(o, "|{}", " --- |".repeat(columns.len()));
                    for row in rows {
                        let _ = writeln!(o, "{}", line(row));
                    }
                    o.push('\n');
                    if let Some(n) = note {
                        let _ = writeln!(o, "_{}_\n", esc_md(n));
                    }
                }
                Block::Finding(f) => {
                    let _ = writeln!(o, "### {}\n", esc_md(&f.title));
                    let _ = writeln!(o, "_{}_\n", esc_md(&f.level));
                    let _ = writeln!(o, "{}\n", esc_md(&f.detail));
                    for e in &f.evidence {
                        let _ = writeln!(o, "- {}", esc_md(e));
                    }
                    if !f.evidence.is_empty() {
                        o.push('\n');
                    }
                }
            }
        }
    }
    let _ = writeln!(o, "---\n\n{}", esc_md(&doc.footer));
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anonymize::AnonymizeOptions;
    use crate::document::{Field, Section, SectionId};

    fn doc(text: &str) -> Document {
        Document {
            format: 1,
            language: "en".into(),
            title: text.into(),
            subtitle: String::new(),
            generated: 0,
            anonymized: AnonymizeOptions::NONE,
            anonymized_note: None,
            sections: vec![Section {
                id: SectionId::Summary,
                title: "S".into(),
                blocks: vec![
                    Block::Paragraph { text: text.into() },
                    Block::Fields {
                        fields: vec![Field {
                            label: text.into(),
                            value: text.into(),
                        }],
                    },
                ],
            }],
            footer: String::new(),
        }
    }

    #[test]
    fn escapes_markup() {
        let evil = "<script>alert(1)</script> [x](javascript:y) | *b*";
        let h = html(&doc(evil));
        assert!(!h.contains("<script>"));
        assert!(h.contains("&lt;script&gt;"));
        let m = markdown(&doc(evil));
        assert!(m.contains("\\<script\\>"));
        assert!(m.contains("\\[x\\](javascript:y)"));
        assert!(!m.contains("| *b*"));
    }
}
