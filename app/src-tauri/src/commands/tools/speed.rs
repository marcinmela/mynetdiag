//! The speed test as a run of the Tools tab (S22, ADR 027): the policy check before the run
//! exists, other monitors paused while it runs, the report stored at the end.

use std::sync::Arc;

use lagtrail_core::speed::{self as core_speed, Options, Origin, ThreadTransfers};

use super::probes::{Failure, resolve};
use super::request::ToolRequest;
use super::runs::{RunFailure, RunState, StartError, ToolRuns};
use super::view::ToolResult;
use super::{CommandError, CommandResult, ToolRunId};
use crate::db::Db;
use crate::monitors::Monitors;
use crate::speed::{self, SpeedView};
use crate::state::AppState;

/// Ends the `load` pause of other monitors however the run ends.
pub(crate) struct LoadPause(Arc<Monitors>);

impl LoadPause {
    pub(crate) fn begin(monitors: Arc<Monitors>) -> LoadPause {
        monitors.load(true);
        LoadPause(monitors)
    }
}

impl Drop for LoadPause {
    fn drop(&mut self) {
        self.0.load(false);
    }
}

pub async fn start(
    state: &AppState,
    runs: &ToolRuns,
    monitors: Arc<Monitors>,
    allow_metered: bool,
) -> CommandResult<ToolRunId> {
    if runs
        .list()
        .iter()
        .any(|r| r.state == RunState::Running && matches!(r.request, ToolRequest::Speed { .. }))
    {
        return Err(CommandError::new("tools-busy"));
    }
    // The network (metered, the gateway) and the policy, off the main thread.
    let db = state.db.clone();
    let (context, network) = tauri::async_runtime::spawn_blocking(move || {
        let network = crate::monitors::identify(&db);
        let context = speed::context(&db.lock(), Some(network.metered));
        (context, network)
    })
    .await
    .map_err(|e| CommandError::with_detail("check-failed", e))?;
    let options = Options {
        origin: Origin::Manual,
        allow_metered,
        server: None,
        duration: None,
    };
    core_speed::plan(&context, &options, std::net::Ipv4Addr::UNSPECIFIED.into())
        .map_err(speed::refused)?;

    let request = ToolRequest::Speed { allow_metered };
    let (id, cancel, reporter) = runs.begin(request).map_err(|e| match e {
        StartError::Busy => CommandError::new("tools-busy"),
    })?;
    let service = runs.clone();
    let db = state.db.clone();
    let spawned = state.engine.spawn(move |prober| async move {
        let job = {
            let cancel = cancel.clone();
            async move {
                let target = resolve(&context.settings.latency_target, &cancel).await?;
                reporter.resolved(target);
                let _pause = LoadPause::begin(monitors);
                let transfers = ThreadTransfers {
                    prober: prober.clone(),
                };
                let publisher = reporter.clone();
                let report = speed::run_manual(
                    &prober,
                    &transfers,
                    &context,
                    &options,
                    target,
                    &cancel,
                    &mut |view| publisher.publish(ToolResult::Speed(Box::new(view.clone()))),
                )
                .await
                // The policy was checked above; it can only refuse here if settings changed.
                .map_err(|r| Failure::NotResolved(r.code().into()))?;
                let mut view = SpeedView::new();
                view.finish(report.clone());
                let network_id = network.network_id;
                let stored = tokio::task::spawn_blocking(move || {
                    speed::record(&db.lock(), &report, Origin::Manual, None, network_id)
                })
                .await;
                view.test_id = match stored {
                    Ok(Ok(id)) => Some(id),
                    Ok(Err(e)) => {
                        eprintln!("speed: {e}");
                        None
                    }
                    Err(_) => None,
                };
                reporter.publish(ToolResult::Speed(Box::new(view)));
                Ok(())
            }
        };
        service.drive(id, cancel, job).await;
    });
    if !spawned {
        runs.finish(id, RunState::Failed, Some(RunFailure::Interrupted));
        return Err(CommandError::new("engine-stopped"));
    }
    Ok(id)
}

/// A stored test as the view of a finished run.
pub fn stored(db: &Db, id: i64) -> CommandResult<Option<SpeedView>> {
    let row = db
        .lock()
        .speed_test(id)
        .map_err(|e| CommandError::with_detail("storage-failed", e))?;
    let Some(row) = row else { return Ok(None) };
    let report: core_speed::SpeedReport = serde_json::from_str(&row.report)
        .map_err(|e| CommandError::with_detail("storage-failed", e))?;
    let mut view = SpeedView::new();
    view.finish(report);
    view.test_id = Some(row.id);
    Ok(Some(view))
}
