//! The measurement engine: one thread with its own `tokio` runtime and the app's one [`Prober`].
//!
//! ADR 009: a prober binds its ICMP listener to the runtime that first uses it, and its packet
//! budget is global. So every measurement of the app (a scan, a tool of the Tools tab, later the
//! monitors) runs here, on the same prober, and shares one packet budget: the prober's default,
//! 100 packets/s as in the CLI (the monitors' 20 packets/s of DESIGN §10.2 is S15's). Jobs are
//! `spawn_local`ed, so their futures need not be `Send`.
//!
//! Tauri's own async runtime is for commands; it never sends probes.

use std::future::Future;
use std::pin::Pin;

use lagtrail_probe::Prober;
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

type Job = Box<dyn FnOnce(Prober) -> Pin<Box<dyn Future<Output = ()>>> + Send>;

/// Handle to the engine thread. Cheap to clone.
#[derive(Clone)]
pub struct Engine {
    jobs: UnboundedSender<Job>,
}

impl Engine {
    /// Starts the engine thread. It runs until the process exits.
    pub fn start() -> std::io::Result<Engine> {
        let (jobs, mut rx) = unbounded_channel::<Job>();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::Builder::new()
            .name("engine".into())
            .spawn(move || {
                let local = tokio::task::LocalSet::new();
                local.block_on(&runtime, async move {
                    // Created on this runtime, so its ICMP listener lives here (ADR 009).
                    let prober = Prober::default();
                    while let Some(job) = rx.recv().await {
                        tokio::task::spawn_local(job(prober.clone()));
                    }
                });
            })?;
        Ok(Engine { jobs })
    }

    /// Runs `job` on the engine thread with the shared prober. Returns `false` if the engine
    /// has stopped.
    pub fn spawn<F, Fut>(&self, job: F) -> bool
    where
        F: FnOnce(Prober) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + 'static,
    {
        self.jobs
            .send(Box::new(move |prober| Box::pin(job(prober))))
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    #[test]
    fn jobs_run_on_one_thread_with_one_prober() {
        let engine = Engine::start().unwrap();
        let (tx, rx) = mpsc::channel();
        for _ in 0..2 {
            let tx = tx.clone();
            assert!(engine.spawn(move |prober| async move {
                // A non-Send future is fine.
                let local = std::rc::Rc::new(prober.config().packets_per_second);
                tokio::task::yield_now().await;
                tx.send((std::thread::current().id(), *local)).unwrap();
            }));
        }
        let a = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let b = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(a.0, b.0);
        assert_ne!(a.0, std::thread::current().id());
    }
}
