//! The experiment step in progress (DESIGN §9.2): instructions shown, waiting for the network
//! change, the network check, then the same test suite. One step at a time, like scans.
//!
//! The state lives here and `comparisons_step` reads it; `experimentUpdated` announces each
//! change, so a window that reloads catches up by asking (ADR 015). Nothing is stored until the
//! run starts: a step cut short by quitting the app leaves no trace.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lagtrail_core::fingerprint::Fingerprint;
use lagtrail_diagnosis::experiments::{self, Change, Check, Expect, NetworkRelation};
use lagtrail_platform::local::events::Watcher;
use lagtrail_platform::local::interfaces::InterfaceKind;
use lagtrail_store::{ExperimentId, RunId};
use serde::Serialize;
use std::net::IpAddr;

use super::view::change_id;
use crate::events::{AppEvent, EventBus};

/// How long the network must stay quiet after a change before it is checked: joining a
/// network comes as a burst of events (interface, address, route, DNS).
pub const SETTLE: Duration = Duration::from_secs(4);
/// How long the app watches for a change. Afterwards only "Done" checks the network.
pub const WAIT_LIMIT: Duration = Duration::from_secs(15 * 60);
const POLL: Duration = Duration::from_millis(250);

/// The network check, as the tab shows it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckView {
    pub relation: NetworkRelation,
    pub expect: Option<Expect>,
    pub interface: Option<String>,
    pub interface_kind: Option<InterfaceKind>,
    pub gateway: Option<IpAddr>,
    pub network_ok: bool,
    pub interface_ok: bool,
}

impl From<Check> for CheckView {
    fn from(c: Check) -> CheckView {
        CheckView {
            relation: c.relation,
            expect: c.expect,
            interface: c.interface,
            interface_kind: c.interface_kind,
            gateway: c.gateway,
            network_ok: c.network_ok,
            interface_ok: c.interface_ok,
        }
    }
}

/// Where the step is.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(
    tag = "phase",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum Phase {
    /// Instructions shown; waiting for a network change or "Done".
    Waiting {
        /// The system's change events are watched (false when the watcher is unavailable or
        /// the wait limit passed: then only "Done" moves on).
        watching: bool,
        /// The last check found no network (no gateway) yet.
        no_network: bool,
    },
    /// A change came; waiting for the network to settle.
    Settling,
    /// The network was checked. The UI starts the run itself when the check is as expected,
    /// and asks the user otherwise.
    Checked { check: CheckView },
    /// The test suite runs.
    Running { run_id: RunId },
}

/// The step in progress.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StepView {
    pub experiment_id: ExperimentId,
    pub change: Change,
    pub change_id: &'static str,
    /// Unix milliseconds.
    pub started: i64,
    #[serde(flatten)]
    pub phase: Phase,
}

struct Step {
    token: u64,
    view: StepView,
    home: Option<Fingerprint>,
    stop: Arc<AtomicBool>,
}

/// The step in progress, if any. Cheap to clone.
#[derive(Clone)]
pub struct Steps {
    inner: Arc<Inner>,
}

struct Inner {
    bus: EventBus,
    step: Mutex<Option<Step>>,
    next: Mutex<u64>,
}

/// A step that was begun: `token` names it in later calls from the watcher.
pub struct Begun {
    pub token: u64,
    pub stop: Arc<AtomicBool>,
}

impl Steps {
    pub fn new(bus: EventBus) -> Steps {
        Steps {
            inner: Arc::new(Inner {
                bus,
                step: Mutex::new(None),
                next: Mutex::new(0),
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Step>> {
        self.inner.step.lock().expect("experiment step lock")
    }

    fn announce(&self, experiment_id: ExperimentId) {
        self.inner
            .bus
            .emit(AppEvent::ExperimentUpdated { experiment_id });
    }

    /// Begins `change` in experiment `experiment_id`, replacing any step in progress.
    pub fn begin(
        &self,
        experiment_id: ExperimentId,
        change: Change,
        home: Option<Fingerprint>,
        now_ms: i64,
    ) -> Begun {
        let token = {
            let mut next = self.inner.next.lock().expect("step counter lock");
            *next += 1;
            *next
        };
        let stop = Arc::new(AtomicBool::new(false));
        let old = self.lock().replace(Step {
            token,
            view: StepView {
                experiment_id,
                change,
                change_id: change_id(change),
                started: now_ms,
                phase: Phase::Waiting {
                    watching: change.waits_for_network(),
                    no_network: false,
                },
            },
            home,
            stop: stop.clone(),
        });
        if let Some(old) = old {
            old.stop.store(true, Ordering::Relaxed);
            if old.view.experiment_id != experiment_id {
                self.announce(old.view.experiment_id);
            }
        }
        self.announce(experiment_id);
        Begun { token, stop }
    }

    /// Applies `f` to the step named `token`, if it is still the one in progress, and
    /// announces it.
    fn update(&self, token: u64, f: impl FnOnce(&mut Step)) -> bool {
        let id = {
            let mut step = self.lock();
            match step.as_mut().filter(|s| s.token == token) {
                Some(s) => {
                    f(s);
                    s.view.experiment_id
                }
                None => return false,
            }
        };
        self.announce(id);
        true
    }

    /// A network change came: wait for it to settle.
    pub fn settling(&self, token: u64) -> bool {
        self.update(token, |s| {
            if matches!(s.view.phase, Phase::Waiting { .. }) {
                s.view.phase = Phase::Settling;
            }
        })
    }

    /// The watcher stopped (unavailable, or the wait limit passed): only "Done" moves on.
    pub fn stop_watching(&self, token: u64) -> bool {
        self.update(token, |s| match &mut s.view.phase {
            Phase::Waiting { watching, .. } => *watching = false,
            Phase::Settling => {
                s.view.phase = Phase::Waiting {
                    watching: false,
                    no_network: false,
                }
            }
            _ => {}
        })
    }

    /// The network as read now. Without a gateway the step keeps waiting. Returns whether the
    /// step moved to [`Phase::Checked`].
    pub fn checked(&self, token: u64, current: &Fingerprint) -> bool {
        let mut done = false;
        self.update(token, |s| {
            if matches!(s.view.phase, Phase::Running { .. }) {
                return;
            }
            let check = experiments::check(s.view.change, s.home.as_ref(), current);
            if check.gateway.is_none() {
                let watching = match s.view.phase {
                    Phase::Waiting { watching, .. } => watching,
                    _ => !s.stop.load(Ordering::Relaxed),
                };
                s.view.phase = Phase::Waiting {
                    watching,
                    no_network: true,
                };
            } else {
                s.view.phase = Phase::Checked {
                    check: check.into(),
                };
                done = true;
            }
        });
        done
    }

    /// The step's test suite started as `run_id`. The watcher is no longer needed.
    pub fn running(&self, experiment_id: ExperimentId, run_id: RunId) -> bool {
        let token = match self.lock().as_ref() {
            Some(s) if s.view.experiment_id == experiment_id => {
                s.stop.store(true, Ordering::Relaxed);
                s.token
            }
            _ => return false,
        };
        self.update(token, |s| s.view.phase = Phase::Running { run_id })
    }

    /// Ends the step of `experiment_id` (cancelled, or the experiment deleted).
    pub fn cancel(&self, experiment_id: ExperimentId) -> bool {
        let removed = {
            let mut step = self.lock();
            if step
                .as_ref()
                .is_some_and(|s| s.view.experiment_id == experiment_id)
            {
                step.take()
            } else {
                None
            }
        };
        match removed {
            Some(s) => {
                s.stop.store(true, Ordering::Relaxed);
                self.announce(experiment_id);
                true
            }
            None => false,
        }
    }

    /// The step in progress. A running step whose scan is no longer the current one has
    /// ended: it is cleared here.
    pub fn view(&self, scan_running: Option<RunId>) -> Option<StepView> {
        let mut step = self.lock();
        if let Some(s) = step.as_ref()
            && let Phase::Running { run_id } = s.view.phase
            && scan_running != Some(run_id)
        {
            *step = None;
        }
        step.as_ref().map(|s| s.view.clone())
    }

    /// The step of `experiment_id` and its token, for "Done".
    pub fn token_of(&self, experiment_id: ExperimentId) -> Option<u64> {
        self.lock()
            .as_ref()
            .filter(|s| s.view.experiment_id == experiment_id)
            .map(|s| s.token)
    }

    /// The check of the step of `experiment_id`, if it was checked.
    pub fn check_of(&self, experiment_id: ExperimentId) -> Option<(Change, CheckView)> {
        self.lock()
            .as_ref()
            .filter(|s| s.view.experiment_id == experiment_id)
            .and_then(|s| match &s.view.phase {
                Phase::Checked { check } => Some((s.view.change, check.clone())),
                _ => None,
            })
    }
}

/// Watches the system's network events for step `token`: after a change, once the network has
/// been quiet for [`SETTLE`], `read` gives the current fingerprint. Ends when the step moved to
/// a check, was replaced or cancelled (`stop`), or after [`WAIT_LIMIT`].
pub fn watch(steps: Steps, begun: Begun, read: impl Fn() -> Option<Fingerprint> + Send + 'static) {
    let Begun { token, stop } = begun;
    let spawned = std::thread::Builder::new()
        .name("experiment-network-wait".into())
        .spawn(move || {
            let watcher = match Watcher::start() {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("experiments: network change watcher unavailable: {e}");
                    steps.stop_watching(token);
                    return;
                }
            };
            let wait = wait_for_settled_change(
                |timeout| match watcher.recv_timeout(timeout) {
                    Ok(_) => Event::Change,
                    Err(RecvTimeoutError::Timeout) => Event::Quiet,
                    Err(RecvTimeoutError::Disconnected) => Event::Closed,
                },
                &stop,
                || steps.settling(token),
                || read().is_some_and(|fp| steps.checked(token, &fp)),
            );
            if wait == Wait::GaveUp {
                steps.stop_watching(token);
            }
        });
    if let Err(e) = spawned {
        eprintln!("experiments: cannot start the network wait: {e}");
    }
}

/// What the watcher gave within one poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A network change.
    Change,
    /// Nothing.
    Quiet,
    /// The watcher is gone: stop waiting (only "Done" moves on).
    Closed,
}

/// How [`wait_for_settled_change`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    Checked,
    Stopped,
    GaveUp,
}

/// The waiting loop, apart from the system's watcher (tests drive it with a fake one).
/// `next_event(timeout)` reports a change, nothing, or a closed watcher; `settling()` is called
/// on each change;
/// `check()` once the network has been quiet for [`SETTLE`], and the loop ends when it returns
/// true (else it waits for the next change).
pub fn wait_for_settled_change(
    mut next_event: impl FnMut(Duration) -> Event,
    stop: &AtomicBool,
    mut settling: impl FnMut() -> bool,
    mut check: impl FnMut() -> bool,
) -> Wait {
    wait_with_clock(
        &mut next_event,
        stop,
        &mut settling,
        &mut check,
        Instant::now,
        (SETTLE, WAIT_LIMIT),
    )
}

fn wait_with_clock(
    next_event: &mut dyn FnMut(Duration) -> Event,
    stop: &AtomicBool,
    settling: &mut dyn FnMut() -> bool,
    check: &mut dyn FnMut() -> bool,
    now: impl Fn() -> Instant,
    (settle, limit): (Duration, Duration),
) -> Wait {
    let deadline = now() + limit;
    let mut last_change: Option<Instant> = None;
    loop {
        if stop.load(Ordering::Relaxed) {
            return Wait::Stopped;
        }
        if now() >= deadline {
            return Wait::GaveUp;
        }
        match next_event(POLL) {
            Event::Change => {
                last_change = Some(now());
                if !settling() {
                    return Wait::Stopped;
                }
            }
            Event::Quiet => {}
            Event::Closed => return Wait::GaveUp,
        }
        if last_change.is_some_and(|t| now().duration_since(t) >= settle) {
            last_change = None;
            if check() {
                return Wait::Checked;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::Mutex as StdMutex;

    use lagtrail_diagnosis::fixture;

    use super::*;
    use crate::events::testing::recording_bus;

    /// `f` without a gateway (offline).
    fn without_gateway(mut f: Fingerprint) -> Fingerprint {
        f.local.gateways.clear();
        f
    }

    fn fingerprints() -> Vec<Fingerprint> {
        fixture::original_experiment()
            .runs
            .into_iter()
            .map(|r| r.report.fingerprint.unwrap())
            .collect()
    }

    #[test]
    fn a_step_goes_from_waiting_to_checked_to_running() {
        let (bus, seen) = recording_bus();
        let steps = Steps::new(bus);
        let fp = fingerprints();
        let begun = steps.begin(7, Change::ToWifi, Some(fp[0].clone()), 1_000);
        let view = steps.view(None).unwrap();
        assert_eq!(view.change_id, "comparisons-change-to-wifi");
        assert_eq!(
            view.phase,
            Phase::Waiting {
                watching: true,
                no_network: false
            }
        );
        assert!(steps.settling(begun.token));
        assert_eq!(steps.view(None).unwrap().phase, Phase::Settling);
        // No network yet: keep waiting.
        let offline = without_gateway(fp[1].clone());
        assert!(!steps.checked(begun.token, &offline));
        assert!(matches!(
            steps.view(None).unwrap().phase,
            Phase::Waiting {
                no_network: true,
                ..
            }
        ));
        assert!(steps.checked(begun.token, &fp[1]));
        let (change, check) = steps.check_of(7).unwrap();
        assert_eq!(change, Change::ToWifi);
        assert!(check.network_ok && check.interface_ok);
        assert!(steps.running(7, 42));
        assert!(begun.stop.load(Ordering::Relaxed), "the watcher stops");
        assert_eq!(
            steps.view(Some(42)).unwrap().phase,
            Phase::Running { run_id: 42 }
        );
        // The scan ended: the step is over.
        assert_eq!(steps.view(None), None);
        assert!(
            seen.lock()
                .unwrap()
                .iter()
                .all(|e| *e == AppEvent::ExperimentUpdated { experiment_id: 7 })
        );
    }

    #[test]
    fn a_different_network_is_checked_but_not_as_expected() {
        let steps = Steps::new(EventBus::default());
        let fp = fingerprints();
        let begun = steps.begin(1, Change::Repeat, Some(fp[0].clone()), 0);
        assert!(steps.checked(begun.token, &fp[2]));
        let (_, check) = steps.check_of(1).unwrap();
        assert_eq!(check.relation, NetworkRelation::Different);
        assert!(!check.network_ok);
    }

    #[test]
    fn a_new_step_replaces_the_old_one_and_stops_its_watcher() {
        let steps = Steps::new(EventBus::default());
        let first = steps.begin(1, Change::ToCable, None, 0);
        let second = steps.begin(2, Change::OtherNetwork, None, 0);
        assert!(first.stop.load(Ordering::Relaxed));
        assert!(!steps.settling(first.token), "the old token is ignored");
        assert!(!steps.cancel(1));
        assert!(steps.cancel(2));
        assert!(second.stop.load(Ordering::Relaxed));
        assert_eq!(steps.view(None), None);
    }

    #[test]
    fn the_wait_checks_only_after_the_network_settles() {
        let t = Cell::new(Instant::now());
        let start = t.get();
        // Events at 0 s and 2 s, then quiet.
        let events = StdMutex::new(vec![Duration::from_secs(2), Duration::ZERO]);
        let checks = Cell::new(Vec::new());
        let stop = AtomicBool::new(false);
        let wait = wait_with_clock(
            &mut |poll| {
                let mut ev = events.lock().unwrap();
                let elapsed = t.get() - start;
                let due = ev.last().is_some_and(|at| *at <= elapsed);
                t.set(t.get() + poll);
                if due {
                    ev.pop();
                    Event::Change
                } else {
                    Event::Quiet
                }
            },
            &stop,
            &mut || true,
            &mut || {
                let mut c = checks.take();
                c.push(t.get() - start);
                let n = c.len();
                checks.set(c);
                n == 1
            },
            || t.get(),
            (Duration::from_secs(4), Duration::from_secs(60)),
        );
        assert_eq!(wait, Wait::Checked);
        let c = checks.take();
        // The first check comes 4 s after the last event (2 s), not after the first.
        assert!(c[0] >= Duration::from_secs(6), "{c:?}");
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn the_wait_gives_up_and_stops() {
        let t = Cell::new(Instant::now());
        let stop = AtomicBool::new(false);
        let wait = wait_with_clock(
            &mut |poll| {
                t.set(t.get() + poll);
                Event::Quiet
            },
            &stop,
            &mut || true,
            &mut || true,
            || t.get(),
            (Duration::from_secs(4), Duration::from_secs(10)),
        );
        assert_eq!(wait, Wait::GaveUp);
        stop.store(true, Ordering::Relaxed);
        let wait = wait_with_clock(
            &mut |_| Event::Quiet,
            &stop,
            &mut || true,
            &mut || true,
            Instant::now,
            (SETTLE, WAIT_LIMIT),
        );
        assert_eq!(wait, Wait::Stopped);
        // A watcher that closed gives up at once instead of spinning.
        let open = AtomicBool::new(false);
        let wait = wait_with_clock(
            &mut |_| Event::Closed,
            &open,
            &mut || true,
            &mut || true,
            Instant::now,
            (SETTLE, WAIT_LIMIT),
        );
        assert_eq!(wait, Wait::GaveUp);
    }
}
