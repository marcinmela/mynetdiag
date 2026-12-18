//! Network changes for a run (ADR 013): `lagtrail-platform`'s change watcher, bridged into the
//! channel [`crate::scan::run`] reads. Shared by the CLI and the app (moved here from the CLI in
//! S11).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::thread::JoinHandle;
use std::time::Duration;

use lagtrail_platform::local::events::{Change, Watcher};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

/// How often the bridge thread checks whether it should stop.
const POLL: Duration = Duration::from_millis(200);

/// Forwards the watcher's changes into a run until dropped. Dropping it stops the thread (and
/// the watcher) within [`POLL`].
#[derive(Debug)]
pub struct ChangeBridge {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// Starts the watcher and the bridge. The watcher reads its first state before it returns, so a
/// change while the fingerprint is read is caught: call this before [`crate::scan::run`].
pub fn watch() -> std::io::Result<(ChangeBridge, UnboundedReceiver<Change>)> {
    let (tx, rx) = unbounded_channel();
    let bridge = ChangeBridge::start(Watcher::start()?, tx)?;
    Ok((bridge, rx))
}

impl ChangeBridge {
    fn start(watcher: Watcher, tx: UnboundedSender<Change>) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let thread = std::thread::Builder::new()
            .name("scan-network-events".into())
            .spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    match watcher.recv_timeout(POLL) {
                        Ok(event) => {
                            if tx.send(event.change).is_err() {
                                break;
                            }
                        }
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            })?;
        Ok(ChangeBridge {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for ChangeBridge {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
