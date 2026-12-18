//! Writes the sample report of the synthetic original session (S10, S18 fixtures: documentation
//! addresses only) in every format, for looking at the templates:
//!
//! ```text
//! cargo run -p lagtrail-report --example sample -- <folder> [en|pl] [--plain]
//! ```
//!
//! `--plain` turns anonymisation off. Never run it on real data: it reads only the fixture.

use lagtrail_diagnosis::fixture;
use lagtrail_i18n::Catalog;
use lagtrail_report::{AnonymizeOptions, ReportOptions, Source, build, bundle, pdf, render};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = std::path::PathBuf::from(args.first().expect("an output folder"));
    let language = args.get(1).map_or("en", String::as_str);
    let anonymize = if args.iter().any(|a| a == "--plain") {
        AnonymizeOptions::NONE
    } else {
        AnonymizeOptions::ALL
    };
    let options = ReportOptions {
        language: language.into(),
        anonymize,
        raw_data: true,
        generated: 1_797_314_400_000,
        utc_offset_minutes: 60,
        app_version: env!("CARGO_PKG_VERSION").into(),
    };
    let source = Source::from_experiment(&fixture::original_experiment());
    let report = build(&source, &options, &Catalog::builtin().expect("catalog"));
    std::fs::create_dir_all(&dir).expect("folder");
    let write = |name: &str, data: &[u8]| {
        std::fs::write(dir.join(format!("sample-{language}.{name}")), data).expect("write");
    };
    write("html", render::html(&report.document).as_bytes());
    write("md", render::markdown(&report.document).as_bytes());
    write("txt", report.ticket.as_bytes());
    write("pdf", &pdf::pdf(&report.document).expect("pdf"));
    write("zip", &bundle::write(&report, env!("CARGO_PKG_VERSION")));
}
