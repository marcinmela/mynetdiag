//! Hourly availability for the History tab's calendar (DESIGN §12.1, G6; S17, ADR 022).
//!
//! An hour's availability is the share of probes that were answered: `1 − failed / measured`,
//! over the chosen monitors, from the hourly aggregates (kept without limit, ADR 019) and, for
//! the hours not aggregated yet, from raw samples. An hour without measurements (sleep, the app
//! not running) has no row: the calendar shows it as "no data", never as down (DESIGN §5.3).

use std::collections::BTreeMap;

use crate::aggregate::{Level, Resolution, Series};
use crate::{MonitorId, Result, Store};

/// One hour of the calendar.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HourAvailability {
    /// Start of the hour (Unix milliseconds).
    pub t: i64,
    /// Probes that measured something (ok, timeout, error).
    pub measured: u64,
    /// Timeouts and errors.
    pub failed: u64,
}

impl Store {
    /// Hours of `[from, to)` with measurements of `monitors`, in time order, summed over them.
    pub fn availability(
        &self,
        monitors: &[MonitorId],
        from: i64,
        to: i64,
    ) -> Result<Vec<HourAvailability>> {
        let mut hours: BTreeMap<i64, HourAvailability> = BTreeMap::new();
        for &id in monitors {
            let Series::Agg { rows, .. } =
                self.series(id, from, to, Resolution::Agg(Level::Hour))?
            else {
                continue;
            };
            for row in rows.iter().filter(|r| r.n > 0) {
                let hour = hours.entry(row.t).or_insert(HourAvailability {
                    t: row.t,
                    ..Default::default()
                });
                hour.measured += u64::from(row.n);
                hour.failed += u64::from(row.lost + row.errors);
            }
        }
        Ok(hours.into_values().collect())
    }
}
