//! The watchdog (DESIGN §5.3): "reports probes that exceeded their time instead of waiting
//! forever".
//!
//! - Every running probe is registered with its hard deadline (`timeout + late_window` after
//!   its first packet, plus a grace period). [`Watchdog::overdue`] lists the ones past it,
//!   including blocking OS calls that outlive their probe (Windows `IcmpSendEcho2` runs on a
//!   blocking thread that cannot be interrupted).
//! - The engine also stops any probe that runs past its deadline plus grace, returns
//!   `timeout` with `watchdog_fired`, counts it and sends a [`WatchdogEvent::Overrun`] to
//!   subscribers. A probe that respects its own timeout never triggers this.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::broadcast;
use tokio::time::Instant;

use crate::spec::Protocol;

/// Something the watchdog noticed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogEvent {
    /// A probe overran its hard limit and was stopped.
    Overrun {
        protocol: Protocol,
        /// The limit it overran (`timeout + late_window + grace`).
        limit: Duration,
    },
}

/// A registered probe that is past its deadline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overdue {
    pub protocol: Protocol,
    pub overdue_by: Duration,
}

#[derive(Debug)]
struct Entry {
    protocol: Protocol,
    deadline: Instant,
}

#[derive(Debug)]
struct Inner {
    next_id: AtomicU64,
    running: Mutex<HashMap<u64, Entry>>,
    overruns: AtomicU64,
    events: broadcast::Sender<WatchdogEvent>,
}

/// Tracks running probes. Cheap to clone; clones share state.
#[derive(Debug, Clone)]
pub struct Watchdog {
    inner: Arc<Inner>,
}

impl Default for Watchdog {
    fn default() -> Self {
        Self::new()
    }
}

impl Watchdog {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                next_id: AtomicU64::new(0),
                running: Mutex::new(HashMap::new()),
                overruns: AtomicU64::new(0),
                events: broadcast::channel(64).0,
            }),
        }
    }

    /// Registers a probe that must finish by `deadline`. It stays registered until the
    /// returned guard is dropped.
    pub fn watch(&self, protocol: Protocol, deadline: Instant) -> WatchGuard {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        self.lock().insert(id, Entry { protocol, deadline });
        WatchGuard {
            inner: self.inner.clone(),
            id,
        }
    }

    /// Number of registered probes and blocking calls.
    pub fn running(&self) -> usize {
        self.lock().len()
    }

    /// Registered probes past their deadline, most overdue first.
    pub fn overdue(&self) -> Vec<Overdue> {
        let now = Instant::now();
        let mut list: Vec<Overdue> = self
            .lock()
            .values()
            .filter(|e| e.deadline < now)
            .map(|e| Overdue {
                protocol: e.protocol,
                overdue_by: now - e.deadline,
            })
            .collect();
        list.sort_by_key(|o| std::cmp::Reverse(o.overdue_by));
        list
    }

    /// Probes stopped by the watchdog so far.
    pub fn overruns(&self) -> u64 {
        self.inner.overruns.load(Ordering::Relaxed)
    }

    /// Receives [`WatchdogEvent`]s from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<WatchdogEvent> {
        self.inner.events.subscribe()
    }

    pub(crate) fn report_overrun(&self, protocol: Protocol, limit: Duration) {
        self.inner.overruns.fetch_add(1, Ordering::Relaxed);
        // No subscribers is fine.
        let _ = self
            .inner
            .events
            .send(WatchdogEvent::Overrun { protocol, limit });
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Entry>> {
        lock(&self.inner.running)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    // The map stays consistent even if a holder panicked: every operation is a single call.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Keeps a probe registered with the [`Watchdog`] while alive.
#[derive(Debug)]
pub struct WatchGuard {
    inner: Arc<Inner>,
    id: u64,
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        lock(&self.inner.running).remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn overdue_lists_only_probes_past_their_deadline() {
        let watchdog = Watchdog::new();
        let now = Instant::now();
        let _late = watchdog.watch(Protocol::IcmpEcho, now + Duration::from_millis(100));
        let early = watchdog.watch(Protocol::Udp, now + Duration::from_secs(10));
        assert_eq!(watchdog.running(), 2);
        assert!(watchdog.overdue().is_empty());
        tokio::time::advance(Duration::from_millis(300)).await;
        assert_eq!(
            watchdog.overdue(),
            [Overdue {
                protocol: Protocol::IcmpEcho,
                overdue_by: Duration::from_millis(200)
            }]
        );
        drop(early);
        assert_eq!(watchdog.running(), 1);
    }

    #[tokio::test]
    async fn overruns_are_counted_and_broadcast() {
        let watchdog = Watchdog::new();
        let mut events = watchdog.subscribe();
        watchdog.report_overrun(Protocol::Dns, Duration::from_secs(1));
        assert_eq!(watchdog.overruns(), 1);
        assert_eq!(
            events.recv().await.unwrap(),
            WatchdogEvent::Overrun {
                protocol: Protocol::Dns,
                limit: Duration::from_secs(1)
            }
        );
    }
}
