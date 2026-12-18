//! Data export: CSV, NDJSON and JSON (DESIGN §12.2; S17, ADR 022).
//!
//! Writers stream to any `impl Write`, so a week of raw samples (about half a million rows) goes
//! from the database to a file without passing through the UI. The app saves files with them;
//! the evidence bundle (S19) can reuse them.
//!
//! - **CSV** is written for spreadsheets: UTF-8 with a byte order mark (so Excel reads Polish
//!   characters as UTF-8), CRLF line ends, fields quoted when needed. The [`CsvDialect`] follows the
//!   UI's language: `,` and a decimal point in English, `;` and a decimal comma in languages that
//!   write numbers with a comma (Polish), as Excel expects in those locales. Times are local
//!   (`YYYY-MM-DD HH:MM:SS`, which Excel reads as a date) with a Unix-millisecond column next to
//!   them. Text that could start a formula (`= + - @`, tab, CR) gets a leading `'`.
//! - **NDJSON** is one JSON object per line. The first line is a header
//!   (`{"type":"header","format":"lagtrail-export","version":1,…}`); every other line has a
//!   `type`: `sample`, `aggregate`, `run`, `result`, `finding`, `timeline`. Field names are
//!   camelCase; times are Unix milliseconds; JSON columns are embedded as JSON.
//! - **JSON** is the same objects in one document: `{"header":{…},"records":[…]}`.

use std::collections::HashMap;
use std::io::{self, Write};

use chrono::{DateTime, Local, TimeZone, Utc};
use lagtrail_store::aggregate::{Level, Resolution, Series};
use lagtrail_store::{AggRow, MonitorId, RunId, SampleRow, Store, StoredRun};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The `format` of the header.
pub const FORMAT: &str = "lagtrail-export";
/// The format's version; raised when a field changes meaning or goes away.
pub const VERSION: u32 = 1;
/// UTF-8 byte order mark.
pub const BOM: &[u8] = b"\xEF\xBB\xBF";

/// Samples are read a day at a time.
const CHUNK_MS: i64 = 24 * 3_600_000;

/// The file format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Csv,
    Ndjson,
    Json,
}

impl Format {
    pub fn extension(self) -> &'static str {
        match self {
            Format::Csv => "csv",
            Format::Ndjson => "ndjson",
            Format::Json => "json",
        }
    }
}

/// How numbers and fields are separated in a CSV file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsvDialect {
    /// `,` between fields, `.` in numbers (English).
    Comma,
    /// `;` between fields, `,` in numbers (Polish and other languages with a decimal comma).
    Semicolon,
}

/// Languages whose numbers use a decimal comma, so Excel in that locale splits CSV on `;`.
const DECIMAL_COMMA: &[&str] = &[
    "bg", "cs", "da", "de", "es", "et", "fi", "fr", "hr", "hu", "id", "it", "lt", "lv", "nb", "nl",
    "nn", "pl", "pt", "ro", "ru", "sk", "sl", "sr", "sv", "tr", "uk",
];

impl CsvDialect {
    /// The dialect for a UI language code (`pl`, `en-GB`).
    pub fn for_language(code: &str) -> CsvDialect {
        let primary = code
            .split(['-', '_'])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        if DECIMAL_COMMA.contains(&primary.as_str()) {
            CsvDialect::Semicolon
        } else {
            CsvDialect::Comma
        }
    }

    fn delimiter(self) -> char {
        match self {
            CsvDialect::Comma => ',',
            CsvDialect::Semicolon => ';',
        }
    }
}

/// Which clock times are written in (CSV only; JSON has Unix milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Zone {
    Utc,
    Local,
}

/// `YYYY-MM-DD HH:MM:SS` of a Unix-millisecond time.
pub fn format_time(ms: i64, zone: Zone) -> String {
    let utc: DateTime<Utc> = Utc
        .timestamp_millis_opt(ms)
        .single()
        .unwrap_or(DateTime::UNIX_EPOCH);
    match zone {
        Zone::Utc => utc.format("%Y-%m-%d %H:%M:%S").to_string(),
        Zone::Local => utc
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string(),
    }
}

/// One CSV field.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Cell<'a> {
    Text(&'a str),
    Int(i64),
    Num(Option<f64>),
    /// A time, written in the writer's zone.
    Time(i64),
    Bool(bool),
    Empty,
}

/// Writes CSV rows.
pub struct CsvWriter<W: Write> {
    w: W,
    dialect: CsvDialect,
    zone: Zone,
    rows: u64,
}

impl<W: Write> CsvWriter<W> {
    /// Starts the file with the byte order mark.
    pub fn new(mut w: W, dialect: CsvDialect, zone: Zone) -> io::Result<Self> {
        w.write_all(BOM)?;
        Ok(CsvWriter {
            w,
            dialect,
            zone,
            rows: 0,
        })
    }

    pub fn row(&mut self, cells: &[Cell<'_>]) -> io::Result<()> {
        let mut line = String::new();
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                line.push(self.dialect.delimiter());
            }
            match *cell {
                Cell::Text(t) => self.push_text(&mut line, t),
                Cell::Int(n) => line.push_str(&n.to_string()),
                Cell::Num(Some(v)) if v.is_finite() => line.push_str(&self.number(v)),
                Cell::Num(_) | Cell::Empty => {}
                Cell::Time(ms) => line.push_str(&format_time(ms, self.zone)),
                Cell::Bool(b) => line.push_str(if b { "1" } else { "0" }),
            }
        }
        line.push_str("\r\n");
        self.rows += 1;
        self.w.write_all(line.as_bytes())
    }

    /// Up to three decimals, trailing zeros dropped.
    fn number(&self, v: f64) -> String {
        let mut s = format!("{v:.3}");
        if s.contains('.') {
            let trimmed = s.trim_end_matches('0').trim_end_matches('.').len();
            s.truncate(trimmed);
        }
        if s == "-0" {
            s = "0".into();
        }
        if self.dialect == CsvDialect::Semicolon {
            s = s.replace('.', ",");
        }
        s
    }

    fn push_text(&self, line: &mut String, text: &str) {
        // A spreadsheet would run text starting like a formula (CSV injection).
        let guarded = matches!(
            text.chars().next(),
            Some('=' | '+' | '-' | '@' | '\t' | '\r')
        );
        let needs_quotes = guarded
            || text.contains(self.dialect.delimiter())
            || text.contains(['"', '\n', '\r'])
            || text.starts_with(' ')
            || text.ends_with(' ');
        if needs_quotes {
            line.push('"');
        }
        if guarded {
            line.push('\'');
        }
        for c in text.chars() {
            if c == '"' {
                line.push('"');
            }
            line.push(c);
        }
        if needs_quotes {
            line.push('"');
        }
    }

    /// Rows written, the header included.
    pub fn rows(&self) -> u64 {
        self.rows
    }

    pub fn finish(mut self) -> io::Result<W> {
        self.w.flush()?;
        Ok(self.w)
    }
}

/// Writes JSON records: one per line (NDJSON) or one document.
pub struct JsonWriter<W: Write> {
    w: W,
    lines: bool,
    records: u64,
}

impl<W: Write> JsonWriter<W> {
    /// Writes the header. `format` is [`Format::Ndjson`] or [`Format::Json`].
    pub fn new(mut w: W, format: Format, header: &Value) -> io::Result<Self> {
        let lines = format != Format::Json;
        if lines {
            let mut header = header.clone();
            header["type"] = json!("header");
            serde_json::to_writer(&mut w, &header)?;
            w.write_all(b"\n")?;
        } else {
            w.write_all(b"{\"header\":")?;
            serde_json::to_writer(&mut w, header)?;
            w.write_all(b",\"records\":[")?;
        }
        Ok(JsonWriter {
            w,
            lines,
            records: 0,
        })
    }

    pub fn record(&mut self, value: &Value) -> io::Result<()> {
        if !self.lines && self.records > 0 {
            self.w.write_all(b",")?;
        }
        if !self.lines {
            self.w.write_all(b"\n")?;
        }
        serde_json::to_writer(&mut self.w, value)?;
        if self.lines {
            self.w.write_all(b"\n")?;
        }
        self.records += 1;
        Ok(())
    }

    pub fn records(&self) -> u64 {
        self.records
    }

    pub fn finish(mut self) -> io::Result<W> {
        if !self.lines {
            self.w.write_all(b"\n]}\n")?;
        }
        self.w.flush()?;
        Ok(self.w)
    }
}

/// The header of an export.
pub fn header(contents: &str, from: i64, to: i64, created: i64, app_version: &str) -> Value {
    json!({
        "format": FORMAT,
        "version": VERSION,
        "contents": contents,
        "from": from,
        "to": to,
        "created": created,
        "app": app_version,
    })
}

/// A monitor as the export names it (the UI's name, which may be automatic).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorName {
    pub id: MonitorId,
    pub name: String,
}

/// Where an export goes, and how CSV is written.
pub struct Options<'a> {
    pub format: Format,
    pub dialect: CsvDialect,
    pub zone: Zone,
    /// The column title for a column id (CSV), in the UI's language.
    pub column: &'a dyn Fn(&str) -> String,
    pub created: i64,
    pub app_version: &'a str,
}

/// Rows or records written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Written {
    pub records: u64,
}

enum Out<W: Write> {
    Csv(CsvWriter<W>),
    Json(JsonWriter<W>),
}

impl<W: Write> Out<W> {
    fn start(
        w: W,
        o: &Options<'_>,
        contents: &str,
        from: i64,
        to: i64,
        columns: &[&str],
    ) -> io::Result<Self> {
        Ok(if o.format == Format::Csv {
            let mut csv = CsvWriter::new(w, o.dialect, o.zone)?;
            let titles: Vec<String> = columns.iter().map(|c| (o.column)(c)).collect();
            let cells: Vec<Cell<'_>> = titles.iter().map(|t| Cell::Text(t)).collect();
            csv.row(&cells)?;
            Out::Csv(csv)
        } else {
            let h = header(contents, from, to, o.created, o.app_version);
            Out::Json(JsonWriter::new(w, o.format, &h)?)
        })
    }

    fn finish(self) -> io::Result<Written> {
        Ok(match self {
            Out::Csv(c) => {
                let records = c.rows().saturating_sub(1);
                c.finish()?;
                Written { records }
            }
            Out::Json(j) => {
                let records = j.records();
                j.finish()?;
                Written { records }
            }
        })
    }
}

fn parse_json(text: Option<&str>) -> Value {
    text.and_then(|t| serde_json::from_str(t).ok())
        .unwrap_or(Value::Null)
}

fn store_error(e: lagtrail_store::Error) -> io::Error {
    io::Error::other(e)
}

/// Columns of a sample export.
pub const SAMPLE_COLUMNS: &[&str] = &[
    "time",
    "unix-ms",
    "monitor",
    "monitor-id",
    "seq",
    "value-ms",
    "status",
    "late-ms",
    "network-id",
    "meta",
];
/// Columns of an aggregate export.
pub const AGGREGATE_COLUMNS: &[&str] = &[
    "time",
    "unix-ms",
    "monitor",
    "monitor-id",
    "bucket",
    "probes",
    "timeouts",
    "errors",
    "p10-ms",
    "p50-ms",
    "p90-ms",
    "max-ms",
];

fn sample_record(s: &SampleRow, name: &str) -> Value {
    json!({
        "type": "sample",
        "monitorId": s.monitor_id,
        "monitor": name,
        "t": s.t,
        "seq": s.seq,
        "valueMs": s.value_ms,
        "status": s.status.as_str(),
        "lateMs": s.late_ms,
        "stalled": s.stalled(),
        "networkId": s.network_id,
        "meta": parse_json(s.meta.as_deref()),
    })
}

fn aggregate_record(a: &AggRow, level: Level, name: &str) -> Value {
    json!({
        "type": "aggregate",
        "monitorId": a.monitor_id,
        "monitor": name,
        "bucket": level.as_str(),
        "t": a.t,
        "probes": a.n,
        "timeouts": a.lost,
        "errors": a.errors,
        "p10Ms": a.p10,
        "p50Ms": a.p50,
        "p90Ms": a.p90,
        "maxMs": a.max,
    })
}

/// Samples (`resolution` raw) or aggregates of `monitors` over `[from, to)`, monitor by monitor
/// in time order.
pub fn monitor_data<W: Write>(
    store: &Store,
    monitors: &[MonitorName],
    from: i64,
    to: i64,
    resolution: Resolution,
    options: &Options<'_>,
    w: W,
) -> io::Result<Written> {
    let (contents, columns) = match resolution {
        Resolution::Raw => ("samples", SAMPLE_COLUMNS),
        Resolution::Agg(_) => ("aggregates", AGGREGATE_COLUMNS),
    };
    let mut out = Out::start(w, options, contents, from, to, columns)?;
    for m in monitors {
        let mut start = from;
        while start < to {
            // Raw samples a day at a time; aggregates are few enough to read at once.
            let end = match resolution {
                Resolution::Raw => (start + CHUNK_MS).min(to),
                Resolution::Agg(_) => to,
            };
            match store
                .series(m.id, start, end, resolution)
                .map_err(store_error)?
            {
                Series::Raw(rows) => {
                    for s in &rows {
                        match &mut out {
                            Out::Csv(c) => c.row(&[
                                Cell::Time(s.t),
                                Cell::Int(s.t),
                                Cell::Text(&m.name),
                                Cell::Int(m.id),
                                Cell::Int(i64::from(s.seq)),
                                Cell::Num(s.value_ms),
                                Cell::Text(s.status.as_str()),
                                Cell::Int(i64::from(s.late_ms)),
                                s.network_id.map_or(Cell::Empty, Cell::Int),
                                s.meta.as_deref().map_or(Cell::Empty, Cell::Text),
                            ])?,
                            Out::Json(j) => j.record(&sample_record(s, &m.name))?,
                        }
                    }
                }
                Series::Agg { level, rows } => {
                    for a in &rows {
                        match &mut out {
                            Out::Csv(c) => c.row(&[
                                Cell::Time(a.t),
                                Cell::Int(a.t),
                                Cell::Text(&m.name),
                                Cell::Int(m.id),
                                Cell::Text(level.as_str()),
                                Cell::Int(i64::from(a.n)),
                                Cell::Int(i64::from(a.lost)),
                                Cell::Int(i64::from(a.errors)),
                                Cell::Num(a.p10),
                                Cell::Num(a.p50),
                                Cell::Num(a.p90),
                                Cell::Num(a.max),
                            ])?,
                            Out::Json(j) => j.record(&aggregate_record(a, level, &m.name))?,
                        }
                    }
                }
            }
            start = end;
        }
    }
    out.finish()
}

/// Columns of a run export (CSV: one row per run).
pub const RUN_COLUMNS: &[&str] = &[
    "time",
    "unix-ms",
    "run-id",
    "suite",
    "state",
    "duration-ms",
    "label",
    "main-finding",
    "evidence-level",
];

/// Diagnostic runs that started in `[from, to)`: in CSV one row per run, in JSON each run with
/// its results and findings.
pub fn runs<W: Write>(
    store: &Store,
    from: i64,
    to: i64,
    options: &Options<'_>,
    w: W,
) -> io::Result<Written> {
    let mut out = Out::start(w, options, "runs", from, to, RUN_COLUMNS)?;
    let ids: Vec<RunId> = run_ids(store, from, to).map_err(store_error)?;
    for id in ids {
        let Some(run) = store.run(id).map_err(store_error)? else {
            continue;
        };
        let s = &run.summary;
        match &mut out {
            Out::Csv(c) => c.row(&[
                Cell::Time(s.started),
                Cell::Int(s.started),
                Cell::Int(s.id),
                Cell::Text(&s.suite),
                Cell::Text(s.state.as_str()),
                s.duration_ms.map_or(Cell::Empty, Cell::Int),
                s.label.as_deref().map_or(Cell::Empty, Cell::Text),
                s.main_finding
                    .as_ref()
                    .map_or(Cell::Empty, |(code, _)| Cell::Text(code)),
                s.main_finding
                    .as_ref()
                    .map_or(Cell::Empty, |(_, level)| Cell::Text(level)),
            ])?,
            Out::Json(j) => {
                for record in run_records(&run) {
                    j.record(&record)?;
                }
            }
        }
    }
    out.finish()
}

/// The records of one run: the run, then its results and findings in order.
pub fn run_records(run: &StoredRun) -> Vec<Value> {
    let s = &run.summary;
    let mut out = vec![json!({
        "type": "run",
        "id": s.id,
        "suite": s.suite,
        "started": s.started,
        "state": s.state.as_str(),
        "durationMs": s.duration_ms,
        "label": s.label,
        "watchdogOverruns": run.watchdog_overruns,
        "outcome": parse_json(s.outcome.as_deref()),
    })];
    for (seq, r) in run.results.iter().enumerate() {
        out.push(json!({
            "type": "result",
            "runId": s.id,
            "seq": seq,
            "testId": r.test_id,
            "data": parse_json(Some(&r.data)),
        }));
    }
    for (seq, f) in run.findings.iter().enumerate() {
        out.push(json!({
            "type": "finding",
            "runId": s.id,
            "seq": seq,
            "code": f.code,
            "level": f.level,
            "main": f.main,
            "evidence": parse_json(Some(&f.evidence)),
        }));
    }
    out
}

fn run_ids(store: &Store, from: i64, to: i64) -> lagtrail_store::Result<Vec<RunId>> {
    let mut stmt = store
        .connection()
        .prepare("SELECT id FROM run WHERE started >= ?1 AND started < ?2 ORDER BY started, id")?;
    stmt.query_map([from, to], |row| row.get(0))?.collect()
}

/// One entry of the History tab's timeline, as exported.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineEntry {
    /// `alert`, `annotation`, `gap`, `run`, `public-ip`.
    pub kind: String,
    pub start: i64,
    pub end: Option<i64>,
    pub monitor_id: Option<MonitorId>,
    /// A short description in the UI's language.
    pub text: String,
    /// The entry's own fields.
    pub data: Value,
}

/// Columns of a timeline export.
pub const TIMELINE_COLUMNS: &[&str] = &[
    "time",
    "unix-ms",
    "end-time",
    "end-unix-ms",
    "kind",
    "monitor",
    "description",
];

/// The timeline, oldest first. `names` gives monitors' names for the CSV column.
pub fn timeline<W: Write>(
    entries: &[TimelineEntry],
    names: &HashMap<MonitorId, String>,
    from: i64,
    to: i64,
    options: &Options<'_>,
    w: W,
) -> io::Result<Written> {
    let mut out = Out::start(w, options, "timeline", from, to, TIMELINE_COLUMNS)?;
    for e in entries {
        match &mut out {
            Out::Csv(c) => {
                let monitor = e
                    .monitor_id
                    .and_then(|id| names.get(&id))
                    .map_or(Cell::Empty, |n| Cell::Text(n));
                c.row(&[
                    Cell::Time(e.start),
                    Cell::Int(e.start),
                    e.end.map_or(Cell::Empty, Cell::Time),
                    e.end.map_or(Cell::Empty, Cell::Int),
                    Cell::Text(&e.kind),
                    monitor,
                    Cell::Text(&e.text),
                ])?;
            }
            Out::Json(j) => {
                let mut v = serde_json::to_value(e).map_err(io::Error::other)?;
                v["type"] = json!("timeline");
                if let Some(name) = e.monitor_id.and_then(|id| names.get(&id)) {
                    v["monitor"] = json!(name);
                }
                j.record(&v)?;
            }
        }
    }
    out.finish()
}

#[cfg(test)]
mod tests;
