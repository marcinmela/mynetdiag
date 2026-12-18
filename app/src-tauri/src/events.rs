//! The live event stream from the core to the UI (ADR 015).
//!
//! The UI subscribes once per window with `shell_subscribe`, passing a Tauri `Channel`. Events
//! are notifications: the state they announce is always readable through a command too (for
//! example `scan_status`), so a window that reloads or misses an event resynchronizes by
//! asking. A channel needs no `core:event` permission (ADR 003).
//!
//! **Adding an event** (docs/CONTRIBUTING-TABS.md): one variant of [`AppEvent`] and its
//! TypeScript twin in `app/ui/src/api/events.ts`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::Serialize;

use crate::scan::{OutcomeKind, ScanProgress};
use lagtrail_store::RunId;

/// One event. Serialized as `{ "kind": "scanProgress", ... }`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum AppEvent {
    /// A scan started or moved on.
    ScanProgress {
        run_id: RunId,
        progress: ScanProgress,
    },
    /// A scan ended and its results are stored (or could not be: `saved` is false).
    ScanFinished {
        run_id: RunId,
        outcome: OutcomeKind,
        saved: bool,
    },
    /// Show a tab (the tray's "Run quick scan" opens Diagnostics).
    Navigate { tab: &'static str },
    /// A run of the Tools tab changed (`tools_run` reads it); `finished` once it ended.
    ToolUpdated { run_id: u64, finished: bool },
    /// An experiment's step changed (`comparisons_step` reads it).
    ExperimentUpdated { experiment_id: i64 },
    /// An alert was raised or cleared (`monitors_alert_rules` and `history_timeline` read it).
    AlertChanged {
        rule_id: i64,
        monitor_id: i64,
        raised: bool,
    },
}

/// Delivers one event; returns `false` once the receiver is gone.
pub type Sink = Arc<dyn Fn(&AppEvent) -> bool + Send + Sync>;

/// Subscribers by window label: a window that reloads replaces its old channel.
#[derive(Clone, Default)]
pub struct EventBus {
    sinks: Arc<Mutex<HashMap<String, Sink>>>,
}

impl EventBus {
    pub fn subscribe(&self, window: &str, sink: Sink) {
        self.sinks
            .lock()
            .expect("event bus lock")
            .insert(window.to_owned(), sink);
    }

    /// Sends `event` to every subscriber and forgets those that are gone.
    pub fn emit(&self, event: AppEvent) {
        let sinks: Vec<(String, Sink)> = self
            .sinks
            .lock()
            .expect("event bus lock")
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        // Sent outside the lock: a sink may be slow.
        let gone: Vec<String> = sinks
            .into_iter()
            .filter(|(_, sink)| !sink(&event))
            .map(|(window, _)| window)
            .collect();
        if !gone.is_empty() {
            let mut map = self.sinks.lock().expect("event bus lock");
            for window in gone {
                map.remove(&window);
            }
        }
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;

    /// A bus with one subscriber that records every event.
    pub fn recording_bus() -> (EventBus, Arc<Mutex<Vec<AppEvent>>>) {
        let bus = EventBus::default();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        bus.subscribe(
            "test",
            Arc::new(move |e| {
                log.lock().unwrap().push(e.clone());
                true
            }),
        );
        (bus, seen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_serialize_with_a_kind_and_camel_case_fields() {
        let json = serde_json::to_value(AppEvent::Navigate { tab: "diagnostics" }).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"kind": "navigate", "tab": "diagnostics"})
        );
        let json = serde_json::to_value(AppEvent::ScanFinished {
            run_id: 7,
            outcome: OutcomeKind::Completed,
            saved: true,
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({"kind": "scanFinished", "runId": 7, "outcome": "completed", "saved": true})
        );
    }

    #[test]
    fn a_window_has_one_subscription_and_dead_ones_are_dropped() {
        let bus = EventBus::default();
        let count = Arc::new(Mutex::new(0));
        for _ in 0..2 {
            let c = count.clone();
            bus.subscribe(
                "main",
                Arc::new(move |_| {
                    *c.lock().unwrap() += 1;
                    true
                }),
            );
        }
        bus.subscribe("gone", Arc::new(|_| false));
        bus.emit(AppEvent::Navigate { tab: "overview" });
        assert_eq!(*count.lock().unwrap(), 1);
        assert_eq!(bus.sinks.lock().unwrap().len(), 1);
    }
}
