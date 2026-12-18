//! Tests of the exporters (S17, ADR 022). Synthetic data only.

use super::*;
use lagtrail_store::{FindingRow, FinishedRun, NewMonitor, NewRun, ResultRow, SampleStatus};

const T0: i64 = 1_700_000_000_000 - 1_700_000_000_000 % 3_600_000; // on the hour
const DAY: i64 = 24 * 3_600_000;

fn column(id: &str) -> String {
    match id {
        "time" => "czas".into(),
        "value-ms" => "wartość (ms)".into(),
        "monitor" => "monitor".into(),
        other => other.into(),
    }
}

fn options(format: Format, dialect: CsvDialect) -> Options<'static> {
    Options {
        format,
        dialect,
        zone: Zone::Utc,
        column: &column,
        created: T0,
        app_version: "0.1.0",
    }
}

fn store_with_samples(days: i64) -> (Store, MonitorId) {
    let mut store = Store::open_in_memory().unwrap();
    let m = store
        .create_monitor(
            &NewMonitor {
                name: "",
                kind: "dns",
                config: r#"{"kind":"dns","server":"192.168.50.1","name":"example.com"}"#,
                interval_ms: 3_600_000,
                enabled: true,
            },
            T0,
        )
        .unwrap()
        .id;
    let rows: Vec<SampleRow> = (0..days * 24)
        .map(|h| SampleRow {
            monitor_id: m,
            t: T0 + h * 3_600_000,
            seq: 0,
            value_ms: (h % 5 != 0).then_some(12.5 + h as f64 / 1000.0),
            status: if h % 5 == 0 {
                SampleStatus::Timeout
            } else {
                SampleStatus::Ok
            },
            late_ms: 3,
            meta: (h == 1).then(|| r#"{"rcode":0}"#.to_owned()),
            network_id: None,
        })
        .collect();
    store.insert_samples(&rows).unwrap();
    (store, m)
}

fn names(m: MonitorId) -> Vec<MonitorName> {
    vec![MonitorName {
        id: m,
        name: "DNS routera (zażółć gęślą jaźń)".into(),
    }]
}

#[test]
fn csv_for_polish_excel_has_a_bom_semicolons_decimal_commas_and_utf8_text() {
    let (store, m) = store_with_samples(1);
    let mut bytes = Vec::new();
    let written = monitor_data(
        &store,
        &names(m),
        T0,
        T0 + DAY,
        Resolution::Raw,
        &options(Format::Csv, CsvDialect::Semicolon),
        &mut bytes,
    )
    .unwrap();
    assert_eq!(written.records, 24);
    // The byte order mark first, so Excel decodes UTF-8.
    assert_eq!(&bytes[..3], BOM);
    let text = std::str::from_utf8(&bytes[3..]).unwrap();
    let lines: Vec<&str> = text.split("\r\n").collect();
    assert_eq!(lines.len(), 26, "24 rows, a header and the empty end");
    assert_eq!(lines[25], "");
    assert!(!text.replace("\r\n", "").contains('\n'), "CRLF only");
    assert_eq!(
        lines[0],
        "czas;unix-ms;monitor;monitor-id;seq;wartość (ms);status;late-ms;network-id;meta"
    );
    assert_eq!(
        lines[1],
        format!("2023-11-14 22:00:00;{T0};DNS routera (zażółć gęślą jaźń);{m};0;;timeout;3;;")
    );
    // A decimal comma, and JSON in a quoted field.
    assert_eq!(
        lines[2],
        format!(
            "2023-11-14 23:00:00;{};DNS routera (zażółć gęślą jaźń);{m};0;12,501;ok;3;;\"{{\"\"rcode\"\":0}}\"",
            T0 + 3_600_000
        )
    );
    // Polish letters are UTF-8 (two bytes each), not a legacy code page.
    let needle = "zażółć".as_bytes();
    assert!(bytes.windows(needle.len()).any(|w| w == needle));
    assert!(text.contains("ż"));
}

#[test]
fn csv_in_english_uses_commas_and_points_and_quotes_fields_with_commas() {
    let (store, m) = store_with_samples(1);
    let mut bytes = Vec::new();
    let monitors = vec![MonitorName {
        id: m,
        name: "DNS, router".into(),
    }];
    monitor_data(
        &store,
        &monitors,
        T0,
        T0 + DAY,
        Resolution::Raw,
        &options(Format::Csv, CsvDialect::Comma),
        &mut bytes,
    )
    .unwrap();
    let text = std::str::from_utf8(&bytes[3..]).unwrap();
    let line = text.split("\r\n").nth(2).unwrap();
    assert!(line.contains(",\"DNS, router\","), "{line}");
    assert!(line.contains(",12.501,ok,"), "{line}");
}

#[test]
fn text_that_looks_like_a_formula_is_neutralised() {
    let mut csv = CsvWriter::new(Vec::new(), CsvDialect::Semicolon, Zone::Utc).unwrap();
    csv.row(&[
        Cell::Text("=HYPERLINK(\"x\")"),
        Cell::Text("+1"),
        Cell::Text("@SUM(A1)"),
        Cell::Text("-2"),
        Cell::Num(Some(-2.5)),
        Cell::Text(" padded "),
        Cell::Text("line\nbreak"),
        Cell::Bool(true),
        Cell::Num(None),
        Cell::Num(Some(f64::NAN)),
        Cell::Int(-3),
    ])
    .unwrap();
    let bytes = csv.finish().unwrap();
    assert_eq!(
        std::str::from_utf8(&bytes[3..]).unwrap(),
        "\"'=HYPERLINK(\"\"x\"\")\";\"'+1\";\"'@SUM(A1)\";\"'-2\";-2,5;\" padded \";\"line\nbreak\";1;;;-3\r\n"
    );
}

#[test]
fn the_dialect_follows_the_language() {
    assert_eq!(CsvDialect::for_language("pl"), CsvDialect::Semicolon);
    assert_eq!(CsvDialect::for_language("pl-PL"), CsvDialect::Semicolon);
    assert_eq!(CsvDialect::for_language("de_DE"), CsvDialect::Semicolon);
    assert_eq!(CsvDialect::for_language("en"), CsvDialect::Comma);
    assert_eq!(CsvDialect::for_language("en-GB"), CsvDialect::Comma);
    assert_eq!(CsvDialect::for_language(""), CsvDialect::Comma);
}

#[test]
fn ndjson_has_a_header_and_typed_lines_across_day_chunks() {
    let (store, m) = store_with_samples(3);
    let mut bytes = Vec::new();
    let written = monitor_data(
        &store,
        &names(m),
        T0,
        T0 + 3 * DAY,
        Resolution::Raw,
        &options(Format::Ndjson, CsvDialect::Comma),
        &mut bytes,
    )
    .unwrap();
    assert_eq!(written.records, 72);
    let text = String::from_utf8(bytes).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 73);
    assert_eq!(lines[0]["type"], "header");
    assert_eq!(lines[0]["format"], FORMAT);
    assert_eq!(lines[0]["version"], VERSION);
    assert_eq!(lines[0]["contents"], "samples");
    assert!(lines[1..].iter().all(|l| l["type"] == "sample"));
    assert_eq!(lines[1]["status"], "timeout");
    assert_eq!(lines[1]["valueMs"], Value::Null);
    assert_eq!(lines[2]["meta"], json!({"rcode": 0}));
    assert_eq!(lines[2]["monitor"], "DNS routera (zażółć gęślą jaźń)");
    // In time order, with nothing repeated at the day boundaries.
    let times: Vec<i64> = lines[1..]
        .iter()
        .map(|l| l["t"].as_i64().unwrap())
        .collect();
    assert!(times.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn json_is_one_document_with_the_same_records() {
    let (store, m) = store_with_samples(1);
    let mut bytes = Vec::new();
    monitor_data(
        &store,
        &names(m),
        T0,
        T0 + DAY,
        Resolution::Agg(Level::Hour),
        &options(Format::Json, CsvDialect::Comma),
        &mut bytes,
    )
    .unwrap();
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["header"]["contents"], "aggregates");
    let records = doc["records"].as_array().unwrap();
    assert_eq!(records.len(), 24);
    assert_eq!(records[0]["type"], "aggregate");
    assert_eq!(records[0]["bucket"], "1h");
    assert_eq!(records[0]["probes"], 1);
    assert_eq!(records[0]["timeouts"], 1);
    // An empty export is still a valid document.
    let mut empty = Vec::new();
    monitor_data(
        &store,
        &[],
        T0,
        T0 + DAY,
        Resolution::Raw,
        &options(Format::Json, CsvDialect::Comma),
        &mut empty,
    )
    .unwrap();
    let doc: Value = serde_json::from_slice(&empty).unwrap();
    assert_eq!(doc["records"], json!([]));
}

#[test]
fn runs_export_with_results_and_findings() {
    let mut store = Store::open_in_memory().unwrap();
    let id = store
        .start_run(&NewRun {
            suite: "quick_scan",
            started: T0,
            label: Some("Alert: DNS"),
        })
        .unwrap();
    store
        .finish_run(
            id,
            &FinishedRun {
                started: T0,
                outcome: r#"{"kind":"completed"}"#.into(),
                finished: T0 + 30_000,
                duration_ms: 30_000,
                watchdog_overruns: None,
                results: vec![ResultRow {
                    test_id: "fingerprint".into(),
                    data: r#"{"gateway":"192.168.50.1"}"#.into(),
                }],
                findings: vec![FindingRow {
                    code: "dns_slow".into(),
                    level: "likely".into(),
                    main: true,
                    evidence: "{}".into(),
                }],
            },
        )
        .unwrap();
    let mut bytes = Vec::new();
    let written = runs(
        &store,
        T0,
        T0 + DAY,
        &options(Format::Ndjson, CsvDialect::Comma),
        &mut bytes,
    )
    .unwrap();
    assert_eq!(written.records, 3);
    let lines: Vec<Value> = String::from_utf8(bytes)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[1]["type"], "run");
    assert_eq!(lines[1]["outcome"], json!({"kind": "completed"}));
    assert_eq!(lines[2]["type"], "result");
    assert_eq!(lines[2]["data"]["gateway"], "192.168.50.1");
    assert_eq!(lines[3]["type"], "finding");
    assert_eq!(lines[3]["main"], true);

    let mut csv = Vec::new();
    runs(
        &store,
        T0,
        T0 + DAY,
        &options(Format::Csv, CsvDialect::Semicolon),
        &mut csv,
    )
    .unwrap();
    let text = std::str::from_utf8(&csv[3..]).unwrap();
    let row = text.split("\r\n").nth(1).unwrap();
    assert_eq!(
        row,
        format!(
            "2023-11-14 22:00:00;{T0};{id};quick_scan;finished;30000;Alert: DNS;dns_slow;likely"
        )
    );
}

#[test]
fn timeline_export_names_monitors() {
    let entries = vec![TimelineEntry {
        kind: "alert".into(),
        start: T0,
        end: Some(T0 + 600_000),
        monitor_id: Some(7),
        text: "Przekroczenia i błędy > 5 % przez 3 min".into(),
        data: json!({"peak": 50.0}),
    }];
    let names = HashMap::from([(7, "DNS routera".to_owned())]);
    let mut csv = Vec::new();
    timeline(
        &entries,
        &names,
        T0,
        T0 + DAY,
        &options(Format::Csv, CsvDialect::Semicolon),
        &mut csv,
    )
    .unwrap();
    let text = std::str::from_utf8(&csv[3..]).unwrap();
    assert_eq!(
        text.split("\r\n").nth(1).unwrap(),
        format!(
            "2023-11-14 22:00:00;{T0};2023-11-14 22:10:00;{};alert;DNS routera;Przekroczenia i błędy > 5 % przez 3 min",
            T0 + 600_000
        )
    );
    let mut nd = Vec::new();
    timeline(
        &entries,
        &names,
        T0,
        T0 + DAY,
        &options(Format::Ndjson, CsvDialect::Comma),
        &mut nd,
    )
    .unwrap();
    let line: Value =
        serde_json::from_str(String::from_utf8(nd).unwrap().lines().nth(1).unwrap()).unwrap();
    assert_eq!(line["type"], "timeline");
    assert_eq!(line["kind"], "alert");
    assert_eq!(line["monitor"], "DNS routera");
    assert_eq!(line["data"]["peak"], 50.0);
}
