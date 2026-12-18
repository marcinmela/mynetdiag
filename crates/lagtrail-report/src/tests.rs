//! Acceptance tests of S19 (PLAN.md) on the synthetic fixture of the original session (S10,
//! S18): documentation addresses and the allowlisted placeholder LAN only.
//!
//! - A Polish PDF keeps its Polish characters (checked in the PDF's own text).
//! - With anonymisation on, no output (HTML, Markdown, ticket, PDF text, every file of the
//!   bundle) contains a local address, a MAC address (the Wi-Fi access points' BSSIDs among them)
//!   or a Wi-Fi network name (S20). The search is independent of the anonymiser, and the same
//!   search with anonymisation off must find them, so it is not empty.
//! - A bundle reads back to the same document; a damaged or foreign one is refused.

use std::io::{Cursor, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use lagtrail_diagnosis::experiments::Change;
use lagtrail_diagnosis::fixture;
use lagtrail_i18n::Catalog;

use crate::anonymize::AnonymizeOptions;
use crate::bundle::{self, BundleError};
use crate::compose::{Report, ReportOptions, Source, SourceRun, build};
use crate::render;

/// 2026-12-15 06:00 UTC.
const GENERATED: i64 = 1_797_314_400_000;

fn options(language: &str, anonymize: AnonymizeOptions) -> ReportOptions {
    ReportOptions {
        language: language.into(),
        anonymize,
        raw_data: true,
        generated: GENERATED,
        utc_offset_minutes: 60,
        app_version: "0.1.0".into(),
    }
}

fn experiment_report(language: &str, anonymize: AnonymizeOptions) -> Report {
    let source = Source::from_experiment(&fixture::original_experiment());
    build(
        &source,
        &options(language, anonymize),
        &Catalog::builtin().unwrap(),
    )
}

#[cfg(feature = "pdf")]
/// The text of a PDF, page by page.
fn pdf_text(pdf: &[u8]) -> String {
    let doc = lopdf::Document::load_mem(pdf).expect("a PDF");
    let pages: Vec<u32> = doc.get_pages().keys().copied().collect();
    doc.extract_text(&pages).expect("text")
}

/// Every text file of a bundle.
fn bundle_files(zip: &[u8]) -> Vec<(String, String)> {
    let mut archive = zip::ZipArchive::new(Cursor::new(zip)).unwrap();
    (0..archive.len())
        .map(|i| {
            let mut f = archive.by_index(i).unwrap();
            let mut s = String::new();
            f.read_to_string(&mut s).unwrap();
            (f.name().unwrap().into_owned(), s)
        })
        .collect()
}

/// The Wi-Fi network names of the fixture's runs (home, and the other network).
const SSIDS: [&str; 2] = ["ExampleNet-5G", "Neighbour-1"];

// ---- An identifier search written apart from the anonymiser ----

fn local_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10
        || (o[0] == 172 && (16..32).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 100 && (64..128).contains(&o[1]))
}

/// Local addresses and MACs in `text`, by brute force: every substring that parses.
fn identifiers(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let chars: Vec<char> = text.chars().collect();
    let is_part = |c: char| c.is_ascii_hexdigit() || c == '.' || c == ':' || c == '-' || c == '%';
    let mut i = 0;
    while i < chars.len() {
        if !is_part(chars[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && is_part(chars[i]) {
            i += 1;
        }
        let run: String = chars[start..i].iter().collect();
        // Every substring between separators and of address length.
        let rb: Vec<char> = run.chars().collect();
        for a in 0..rb.len() {
            for b in (a + 7)..=rb.len().min(a + 45) {
                let s: String = rb[a..b].iter().collect();
                let ip4 = s.parse::<Ipv4Addr>().ok().filter(|ip| local_v4(*ip));
                let ip6 = s.parse::<Ipv6Addr>().ok().filter(|ip| {
                    let first = ip.segments()[0];
                    (first & 0xffc0) == 0xfe80
                        || (first & 0xfe00) == 0xfc00
                        || ip.to_ipv4_mapped().is_some_and(local_v4)
                });
                let mac = s.len() == 17
                    && s.split([':', '-']).count() == 6
                    && s.split([':', '-'])
                        .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()));
                if ip4.is_some() || ip6.is_some() || mac {
                    found.push(s);
                }
            }
        }
    }
    found
}

/// Identifiers in the text as written and with every whitespace removed (a PDF may break an
/// address over two lines).
fn identifiers_anywhere(text: &str) -> Vec<String> {
    let mut found = identifiers(text);
    let joined: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    found.extend(identifiers(&joined));
    found
}

#[cfg(feature = "pdf")]
/// Every output of a report: (name, text).
fn outputs(report: &Report) -> Vec<(String, String)> {
    let pdf = crate::pdf::pdf(&report.document).expect("a PDF");
    let mut out = vec![
        ("report.html".to_owned(), render::html(&report.document)),
        ("report.md".to_owned(), render::markdown(&report.document)),
        ("ticket.txt".to_owned(), report.ticket.clone()),
        ("report.pdf (text)".to_owned(), pdf_text(&pdf)),
        // Metadata and anything else stored uncompressed.
        (
            "report.pdf (bytes)".to_owned(),
            String::from_utf8_lossy(&pdf).into_owned(),
        ),
    ];
    let zip = bundle::write(report, "0.1.0");
    for (name, text) in bundle_files(&zip) {
        out.push((format!("bundle:{name}"), text));
    }
    out
}

#[cfg(feature = "pdf")]
#[test]
fn search_finds_identifiers_without_anonymisation() {
    let report = experiment_report("en", AnonymizeOptions::NONE);
    for (name, text) in outputs(&report) {
        if name == "report.pdf (bytes)" || name == "bundle:manifest.json" {
            continue;
        }
        if name.ends_with("ticket.txt") {
            // The ticket names only the provider and the public address.
            continue;
        }
        let found = identifiers_anywhere(&text);
        assert!(
            found.iter().any(|f| f == "192.168.50.1"),
            "{name}: the gateway should be there without anonymisation"
        );
        if name != "bundle:data/matrix.csv" {
            assert!(
                found.iter().any(|f| f == "00:00:5e:00:53:01"),
                "{name}: the router's MAC should be there without anonymisation"
            );
            assert!(
                text.contains(SSIDS[0]),
                "{name}: the home Wi-Fi name should be there without anonymisation"
            );
        }
        if name == "bundle:data/runs.ndjson" {
            assert!(text.contains(SSIDS[1]), "the other network's name");
            assert!(
                found.iter().any(|f| f == "00:00:5e:00:53:10"),
                "the access point's BSSID"
            );
        }
    }
}

#[cfg(feature = "pdf")]
#[test]
fn anonymised_outputs_contain_no_local_or_mac_addresses() {
    for language in ["en", "pl"] {
        let report = experiment_report(language, AnonymizeOptions::ALL);
        for (name, text) in outputs(&report) {
            let found = identifiers_anywhere(&text);
            assert!(found.is_empty(), "{language} {name}: {found:?}");
            let joined: String = text.chars().filter(|c| !c.is_whitespace()).collect();
            for ssid in SSIDS {
                assert!(
                    !text.contains(ssid) && !joined.contains(ssid),
                    "{language} {name} has the Wi-Fi name {ssid}"
                );
            }
            assert!(
                !text.contains("/Users/") && !text.contains("/home/"),
                "{name}"
            );
        }
        // The public address of the fixture is replaced too (the provider's hops and prefix in
        // the same documentation range stay: they are evidence, not the user).
        let public = "203.0.113.45";
        for (name, text) in outputs(&report) {
            assert!(
                !text.contains(public),
                "{language} {name} has the public address"
            );
        }
    }
}

#[test]
fn replacements_are_consistent_and_counted() {
    let report = experiment_report("en", AnonymizeOptions::ALL);
    let html = render::html(&report.document);
    assert!(html.contains("[local-1]"), "the gateway's replacement");
    assert!(html.contains("[mac-1]"));
    let counts = &report.replaced;
    assert!(counts[&crate::IdentifierKind::LocalAddress] >= 2);
    assert!(counts[&crate::IdentifierKind::MacAddress] >= 1);
    // Both Wi-Fi networks: home in the environment, the other one in the raw data.
    assert_eq!(counts[&crate::IdentifierKind::Ssid], 2);
    assert!(
        html.contains("Wi-Fi network: [wifi-1]"),
        "the home network's name"
    );
    // The gateway is the same replacement in the environment and in the matrix.
    let gateway = report
        .document
        .sections
        .iter()
        .flat_map(|s| &s.blocks)
        .find_map(|b| match b {
            crate::document::Block::Fields { fields } => fields
                .iter()
                .find(|f| f.label == "Router (gateway)")
                .map(|f| f.value.clone()),
            _ => None,
        })
        .unwrap();
    assert!(gateway.starts_with("[local-1]"), "{gateway}");
    assert!(
        report
            .matrix_csv
            .as_ref()
            .unwrap()
            .contains("[local-1] · en5")
    );
}

#[test]
fn only_the_chosen_classes_are_replaced() {
    let report = experiment_report(
        "en",
        AnonymizeOptions {
            mac_addresses: true,
            ..AnonymizeOptions::NONE
        },
    );
    let html = render::html(&report.document);
    assert!(html.contains("192.168.50.1"));
    assert!(!html.contains("00:00:5e:00:53:01"));
    assert!(html.contains("203.0.113.45"));
}

#[cfg(feature = "pdf")]
#[test]
fn polish_pdf_keeps_polish_characters() {
    let report = experiment_report("pl", AnonymizeOptions::ALL);
    let (pdf, warnings) = crate::pdf::compile(&report.document);
    assert!(warnings.is_empty(), "{warnings:?}");
    let text = pdf_text(&pdf.unwrap());
    for phrase in [
        "Raport o połączeniu z internetem",
        "Środowisko",
        "Przebieg zdarzeń",
        "Główne ustalenie",
        "Już sprawdzono",
        "Wartości w nawiasach",
    ] {
        assert!(text.contains(phrase), "missing {phrase:?} in:\n{text}");
    }
    // Every Polish letter, lower and upper case, is somewhere in the text.
    let polish = "ąćęłńóśźżŚ";
    for c in polish.chars() {
        assert!(text.contains(c), "missing {c}");
    }
}

#[test]
fn english_report_reads_well() {
    let report = experiment_report("en", AnonymizeOptions::NONE);
    let md = render::markdown(&report.document);
    for expected in [
        "# Internet connection report",
        "## Summary",
        "The main problem found: Flow-dependent loss",
        "## Experiments",
        "After the router restart the fault cleared (D, E).",
        "## Requests",
        "aggregated links (LAG, ECMP)",
        "AS64500",
    ] {
        assert!(md.contains(expected), "missing {expected:?} in:\n{md}");
    }
    // The ticket is short.
    assert!(report.ticket.lines().count() <= 25, "{}", report.ticket);
    assert!(report.ticket.contains("Problem: Flow-dependent loss"));
}

#[test]
fn single_run_report_has_no_experiment_section() {
    let run = SourceRun::diagnosed(Change::Baseline, fixture::original_session());
    let report = build(
        &Source::single(run),
        &options("en", AnonymizeOptions::ALL),
        &Catalog::builtin().unwrap(),
    );
    assert!(report.matrix_csv.is_none());
    assert!(
        !report
            .document
            .sections
            .iter()
            .any(|s| s.id == crate::document::SectionId::Experiment)
    );
    let html = render::html(&report.document);
    assert!(identifiers_anywhere(&html).is_empty());
}

#[test]
fn reports_are_reproducible() {
    let a = bundle::write(&experiment_report("en", AnonymizeOptions::ALL), "0.1.0");
    let b = bundle::write(&experiment_report("en", AnonymizeOptions::ALL), "0.1.0");
    assert_eq!(a, b);
}

#[test]
fn raw_data_uses_the_export_format() {
    let report = experiment_report("en", AnonymizeOptions::ALL);
    let ndjson = report.runs_ndjson.expect("raw data was asked for");
    let lines: Vec<serde_json::Value> = ndjson
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let header = &lines[0];
    assert_eq!(header["type"], "header");
    assert_eq!(header["format"], lagtrail_core::export::FORMAT);
    assert_eq!(header["version"], lagtrail_core::export::VERSION);
    assert_eq!(header["contents"], "report-runs");
    assert_eq!(header["created"], GENERATED);
    assert!(header["from"].as_i64() <= header["to"].as_i64());
    let runs = &lines[1..];
    assert_eq!(runs.len(), fixture::original_experiment().runs.len());
    assert!(runs.iter().all(|r| r["type"] == "reportRun"));
    assert_eq!(runs[0]["letter"], "A");
}

#[test]
fn bundle_reads_back() {
    let report = experiment_report("pl", AnonymizeOptions::ALL);
    let zip = bundle::write(&report, "0.1.0");
    let imported = bundle::read(&zip).unwrap();
    assert_eq!(imported.document, report.document);
    assert_eq!(imported.ticket.as_deref(), Some(report.ticket.as_str()));
    assert_eq!(imported.manifest.language, "pl");
    assert_eq!(imported.manifest.anonymized, AnonymizeOptions::ALL);
    assert!(imported.ignored.is_empty());
    let paths: Vec<&str> = imported
        .manifest
        .files
        .iter()
        .map(|f| f.path.as_str())
        .collect();
    assert_eq!(
        paths,
        [
            "report.json",
            "report.html",
            "report.md",
            "ticket.txt",
            "data/matrix.csv",
            "data/runs.ndjson"
        ]
    );
}

/// Rewrites a bundle, changing one file and optionally the manifest.
fn rezip(zip: &[u8], edit: impl Fn(&str, String) -> Option<String>) -> Vec<u8> {
    use std::io::Write;
    let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, text) in bundle_files(zip) {
        if let Some(text) = edit(&name, text) {
            out.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            out.write_all(text.as_bytes()).unwrap();
        }
    }
    out.finish().unwrap().into_inner()
}

#[test]
fn damaged_or_foreign_bundles_are_refused() {
    let report = experiment_report("en", AnonymizeOptions::ALL);
    let zip = bundle::write(&report, "0.1.0");

    let tampered = rezip(&zip, |name, text| {
        Some(if name == "report.json" {
            text.replace("Summary", "Summarx")
        } else {
            text
        })
    });
    assert!(matches!(
        bundle::read(&tampered),
        Err(BundleError::Corrupt(_))
    ));

    let newer = rezip(&zip, |name, text| {
        Some(if name == "manifest.json" {
            text.replace("\"version\": 1", "\"version\": 2")
        } else {
            text
        })
    });
    assert_eq!(bundle::read(&newer), Err(BundleError::Newer { version: 2 }));

    let foreign = rezip(&zip, |name, text| {
        Some(if name == "manifest.json" {
            text.replace("lagtrail-evidence-bundle", "something-else")
        } else {
            text
        })
    });
    assert_eq!(bundle::read(&foreign), Err(BundleError::NotABundle));

    // Bundles saved before the rename (ADR 029) are still read.
    let legacy = rezip(&zip, |name, text| {
        Some(if name == "manifest.json" {
            text.replace("lagtrail-evidence-bundle", bundle::LEGACY_BUNDLE_FORMAT)
        } else {
            text
        })
    });
    assert!(bundle::read(&legacy).is_ok());

    let no_manifest = rezip(&zip, |name, text| (name != "manifest.json").then_some(text));
    assert_eq!(bundle::read(&no_manifest), Err(BundleError::NoManifest));

    let extra = rezip(&zip, |_, text| Some(text));
    let extra = {
        use std::io::Write;
        let mut w = zip::ZipWriter::new_append(Cursor::new(extra)).unwrap();
        w.start_file("evil.html", zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"<script>").unwrap();
        w.finish().unwrap().into_inner()
    };
    let imported = bundle::read(&extra).unwrap();
    assert_eq!(imported.ignored, ["evil.html"]);

    assert!(matches!(
        bundle::read(b"not a zip"),
        Err(BundleError::NotZip(_))
    ));
    let huge = vec![0u8; bundle::MAX_BUNDLE_BYTES + 1];
    assert_eq!(bundle::read(&huge), Err(BundleError::TooLarge));
}

#[test]
fn gateway_is_found_by_the_search() {
    // The search itself: what it must and must not report.
    assert_eq!(identifiers("gw 192.168.50.1."), ["192.168.50.1"]);
    assert!(identifiers("[local-1] [mac-2] 192.0.2.1 2001:db8::1").is_empty());
    assert!(!identifiers("00:00:5e:00:53:01").is_empty());
    assert!(!identifiers(&Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0x5e, 0x53).to_string()).is_empty());
    assert!(!identifiers("fdff::1").is_empty());
    let _ = IpAddr::from(Ipv4Addr::LOCALHOST);
}

#[cfg(feature = "pdf")]
#[test]
fn pdf_accepts_a_language_with_a_region() {
    let mut report = experiment_report("en", AnonymizeOptions::ALL);
    report.document.language = "pt-BR".into();
    let (pdf, warnings) = crate::pdf::compile(&report.document);
    assert!(pdf.is_ok(), "{pdf:?}");
    assert!(warnings.is_empty(), "{warnings:?}");
}
