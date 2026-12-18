//! Static analysis of `.ftl` files, used by `cargo xtask i18n check`.

use std::collections::BTreeSet;

use fluent_syntax::ast;
use fluent_syntax::parser;

/// One message (`hello = …`) or term (`-brand = …`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Identifier; terms keep their leading `-`.
    pub id: String,
    /// 1-based line of the identifier.
    pub line: usize,
    pub has_value: bool,
    pub attributes: BTreeSet<String>,
    /// Variables (`$name`) used anywhere in the entry.
    pub variables: BTreeSet<String>,
    /// Messages (`other`) and terms (`-term`) referenced by the entry.
    pub references: BTreeSet<String>,
}

/// A syntax error in an `.ftl` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxIssue {
    pub line: usize,
    pub message: String,
}

/// Entries of one `.ftl` file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResourceInfo {
    pub entries: Vec<Entry>,
}

/// Parses `source` and describes its entries, or returns all syntax errors.
pub fn analyze(source: &str) -> Result<ResourceInfo, Vec<SyntaxIssue>> {
    let resource = match parser::parse(source) {
        Ok(resource) => resource,
        Err((_, errors)) => {
            return Err(errors
                .into_iter()
                .map(|e| SyntaxIssue {
                    line: line_of(source, e.slice.clone().unwrap_or(e.pos).start),
                    message: format!("{:?}", e.kind),
                })
                .collect());
        }
    };

    let mut info = ResourceInfo::default();
    for entry in &resource.body {
        let (id, name, value, attributes) = match entry {
            ast::Entry::Message(m) => (
                m.id.name.to_owned(),
                m.id.name,
                m.value.as_ref(),
                &m.attributes,
            ),
            ast::Entry::Term(t) => (
                format!("-{}", t.id.name),
                t.id.name,
                Some(&t.value),
                &t.attributes,
            ),
            _ => continue,
        };
        let mut collected = Entry {
            line: line_of(source, offset_of(source, name)),
            id,
            has_value: value.is_some(),
            attributes: attributes.iter().map(|a| a.id.name.to_owned()).collect(),
            variables: BTreeSet::new(),
            references: BTreeSet::new(),
        };
        if let Some(pattern) = value {
            visit_pattern(pattern, &mut collected);
        }
        for attribute in attributes {
            visit_pattern(&attribute.value, &mut collected);
        }
        info.entries.push(collected);
    }
    Ok(info)
}

fn visit_pattern(pattern: &ast::Pattern<&str>, entry: &mut Entry) {
    for element in &pattern.elements {
        if let ast::PatternElement::Placeable { expression } = element {
            visit_expression(expression, entry);
        }
    }
}

fn visit_expression(expression: &ast::Expression<&str>, entry: &mut Entry) {
    match expression {
        ast::Expression::Select { selector, variants } => {
            visit_inline(selector, entry);
            for variant in variants {
                visit_pattern(&variant.value, entry);
            }
        }
        ast::Expression::Inline(inline) => visit_inline(inline, entry),
    }
}

fn visit_inline(inline: &ast::InlineExpression<&str>, entry: &mut Entry) {
    match inline {
        ast::InlineExpression::VariableReference { id } => {
            entry.variables.insert(id.name.to_owned());
        }
        ast::InlineExpression::MessageReference { id, .. } => {
            entry.references.insert(id.name.to_owned());
        }
        ast::InlineExpression::TermReference { id, arguments, .. } => {
            entry.references.insert(format!("-{}", id.name));
            if let Some(arguments) = arguments {
                visit_arguments(arguments, entry);
            }
        }
        ast::InlineExpression::FunctionReference { arguments, .. } => {
            visit_arguments(arguments, entry);
        }
        ast::InlineExpression::Placeable { expression } => visit_expression(expression, entry),
        ast::InlineExpression::StringLiteral { .. }
        | ast::InlineExpression::NumberLiteral { .. } => {}
    }
}

fn visit_arguments(arguments: &ast::CallArguments<&str>, entry: &mut Entry) {
    for positional in &arguments.positional {
        visit_inline(positional, entry);
    }
    for named in &arguments.named {
        visit_inline(&named.value, entry);
    }
}

/// Byte offset of `needle` in `source`; the parser borrows from `source`, so the
/// identifier slice points into it.
fn offset_of(source: &str, needle: &str) -> usize {
    let start = source.as_ptr() as usize;
    let at = needle.as_ptr() as usize;
    if at >= start && at <= start + source.len() {
        at - start
    } else {
        0
    }
}

fn line_of(source: &str, offset: usize) -> usize {
    source[..offset.min(source.len())].matches('\n').count() + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
-brand = Lagtrail
hello = Hello, { $user }!
    .title = { -brand } greets { $user }
packets =
    { $count ->
        [one] { $count } packet
       *[other] { NUMBER($count) } packets in { $seconds } s
    }
ref = See { hello }
";

    #[test]
    fn collects_ids_variables_attributes_and_references() {
        let info = analyze(SAMPLE).unwrap();
        let ids: Vec<_> = info.entries.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["-brand", "hello", "packets", "ref"]);

        let hello = &info.entries[1];
        assert_eq!(hello.line, 2);
        assert!(hello.attributes.contains("title"));
        assert!(hello.variables.contains("user"));
        assert!(hello.references.contains("-brand"));

        let packets = &info.entries[2];
        assert_eq!(
            packets.variables.iter().collect::<Vec<_>>(),
            ["count", "seconds"]
        );
        assert!(info.entries[3].references.contains("hello"));
    }

    #[test]
    fn reports_syntax_errors_with_lines() {
        let errors = analyze("ok = fine\nbroken = { $x\n").unwrap_err();
        assert_eq!(errors[0].line, 2);
    }
}
