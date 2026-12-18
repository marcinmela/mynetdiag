//! Dates in the report: `2026-12-15 14:03` at a fixed offset from UTC, chosen by the caller
//! (the app passes the computer's offset), so a report renders the same anywhere.

/// `YYYY-MM-DD HH:MM` of Unix milliseconds `ms`, `offset_minutes` east of UTC.
pub fn date_time(ms: i64, offset_minutes: i32) -> String {
    let (y, mo, d, h, mi) = civil(ms, offset_minutes);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}")
}

/// `YYYY-MM-DD`.
pub fn date(ms: i64, offset_minutes: i32) -> String {
    let (y, mo, d, ..) = civil(ms, offset_minutes);
    format!("{y:04}-{mo:02}-{d:02}")
}

/// `HH:MM`.
pub fn clock(ms: i64, offset_minutes: i32) -> String {
    let (.., h, mi) = civil(ms, offset_minutes);
    format!("{h:02}:{mi:02}")
}

/// `UTC+01:00`, `UTC−05:30`, `UTC`.
pub fn offset_label(offset_minutes: i32) -> String {
    if offset_minutes == 0 {
        return "UTC".into();
    }
    let sign = if offset_minutes < 0 { '−' } else { '+' };
    let m = offset_minutes.unsigned_abs();
    format!("UTC{sign}{:02}:{:02}", m / 60, m % 60)
}

/// (year, month, day, hour, minute). Days from the civil calendar (H. Hinnant's algorithm).
fn civil(ms: i64, offset_minutes: i32) -> (i64, u32, u32, u32, u32) {
    let minutes = ms.div_euclid(60_000) + i64::from(offset_minutes);
    let days = minutes.div_euclid(1440);
    let in_day = minutes.rem_euclid(1440);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, (in_day / 60) as u32, (in_day % 60) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_dates() {
        // 2026-12-15 06:00:00 UTC
        let ms = 1_797_314_400_000;
        assert_eq!(date_time(ms, 0), "2026-12-15 06:00");
        assert_eq!(date_time(ms, 60), "2026-12-15 07:00");
        assert_eq!(date_time(ms, -420), "2026-12-14 23:00");
        assert_eq!(date(0, 0), "1970-01-01");
        assert_eq!(date_time(951_782_400_000, 0), "2000-02-29 00:00");
        assert_eq!(clock(ms, 90), "07:30");
        assert_eq!(offset_label(60), "UTC+01:00");
        assert_eq!(offset_label(-330), "UTC−05:30");
        assert_eq!(offset_label(0), "UTC");
    }
}
