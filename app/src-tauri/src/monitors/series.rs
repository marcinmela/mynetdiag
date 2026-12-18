//! Chart series as raw binary IPC (ADR 006, decision 5; ADR 019, decision 9).
//!
//! Little-endian. An 8-byte header, then `columns × rows` `f64` values, column after column, so
//! the UI reads each column as a `Float64Array` view without copying (the data starts at byte 8,
//! aligned for `f64`):
//!
//! | Bytes | Field |
//! |---|---|
//! | 0 | layout version: 1 |
//! | 1 | resolution: 0 raw, 1 one minute, 2 five minutes, 3 one hour |
//! | 2–3 | columns (`u16`) |
//! | 4–7 | rows (`u32`) |
//!
//! Raw columns: `t`, `value` (NaN when there is none), `status` (0 ok, 1 timeout, 2 error,
//! 3 skipped, 4 blocked), `late` (ms) and `seq`. Aggregate columns: `t`, `n`, `lost`, `errors`,
//! `p10`, `p50`, `p90`, `max` (NaN when the bucket has no ok value). Times are Unix
//! milliseconds. Gaps come separately (`monitors_gaps`).

use lagtrail_store::{Level, Resolution, Series};

pub const VERSION: u8 = 1;
pub const RAW_COLUMNS: u16 = 5;
pub const AGG_COLUMNS: u16 = 8;

pub fn resolution_code(r: Resolution) -> u8 {
    match r {
        Resolution::Raw => 0,
        Resolution::Agg(Level::Minute) => 1,
        Resolution::Agg(Level::FiveMinutes) => 2,
        Resolution::Agg(Level::Hour) => 3,
    }
}

/// `raw`, `1m`, `5m`, `1h`.
pub fn parse_resolution(text: &str) -> Option<Resolution> {
    Some(match text {
        "raw" => Resolution::Raw,
        "1m" => Resolution::Agg(Level::Minute),
        "5m" => Resolution::Agg(Level::FiveMinutes),
        "1h" => Resolution::Agg(Level::Hour),
        _ => return None,
    })
}

fn opt(v: Option<f64>) -> f64 {
    v.unwrap_or(f64::NAN)
}

pub fn encode(series: &Series) -> Vec<u8> {
    let (resolution, columns): (Resolution, Vec<Vec<f64>>) = match series {
        Series::Raw(rows) => (
            Resolution::Raw,
            vec![
                rows.iter().map(|s| s.t as f64).collect(),
                rows.iter().map(|s| opt(s.value_ms)).collect(),
                rows.iter().map(|s| f64::from(s.status.code())).collect(),
                rows.iter().map(|s| f64::from(s.late_ms)).collect(),
                rows.iter().map(|s| f64::from(s.seq)).collect(),
            ],
        ),
        Series::Agg { level, rows } => (
            Resolution::Agg(*level),
            vec![
                rows.iter().map(|r| r.t as f64).collect(),
                rows.iter().map(|r| f64::from(r.n)).collect(),
                rows.iter().map(|r| f64::from(r.lost)).collect(),
                rows.iter().map(|r| f64::from(r.errors)).collect(),
                rows.iter().map(|r| opt(r.p10)).collect(),
                rows.iter().map(|r| opt(r.p50)).collect(),
                rows.iter().map(|r| opt(r.p90)).collect(),
                rows.iter().map(|r| opt(r.max)).collect(),
            ],
        ),
    };
    let expected = match resolution {
        Resolution::Raw => RAW_COLUMNS,
        Resolution::Agg(_) => AGG_COLUMNS,
    };
    debug_assert_eq!(columns.len(), usize::from(expected));
    let rows = columns.first().map_or(0, Vec::len);
    let mut out = Vec::with_capacity(8 + columns.len() * rows * 8);
    out.push(VERSION);
    out.push(resolution_code(resolution));
    out.extend_from_slice(&(columns.len() as u16).to_le_bytes());
    out.extend_from_slice(&(rows as u32).to_le_bytes());
    for column in &columns {
        for v in column {
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
    out
}
