//! Installing, updating and uninstalling: the work that changes the root. The window runs one job
//! at a time, on a background thread.

use std::cell::{Cell, RefCell};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use futures::channel::mpsc::UnboundedSender;
use gpui_kit::SharedString;
use ppm::core::app_list::AppList;
use ppm::core::arch::CpuArch;
use ppm::core::config::AppDefinition;
use ppm::engine::launcher::generate_launchers;
use ppm::package::http::HttpClients;
use ppm::package::install::{
    Cancelled, CycleStep, InstallObserver, InstallOutcome, InstallStage, ReinstallPolicy, UpdateTarget,
    install, run_install_cycle, update_plan,
};
use ppm::package::removal;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Job {
    pub(crate) app_id: SharedString,
    pub(crate) app_name: SharedString,
    pub(crate) task: Task,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Task {
    Install,
    Update,
    Uninstall,
}

/// Where a job stands: an application may bring others it needs, so the one at work is named.
#[derive(Debug, Clone)]
pub(crate) struct Progress {
    pub(crate) app_name: SharedString,
    pub(crate) stage: InstallStage,
}

/// Asks a running job to stop.
#[derive(Debug, Clone, Default)]
pub(crate) struct CancelFlag(Arc<AtomicBool>);

impl CancelFlag {
    pub(crate) fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

pub(crate) enum JobOutcome {
    Done,
    Cancelled,
    Failed(SharedString),
}

impl Job {
    /// Does the work and returns when it has ended. Blocks.
    pub(crate) fn run(
        &self,
        root: &Path,
        list: &AppList,
        host: CpuArch,
        cancel: CancelFlag,
        progress: UnboundedSender<Progress>,
    ) -> JobOutcome {
        let reporter = Reporter::new(cancel, progress);
        let result = match self.task {
            Task::Install => self.install(root, list, host, &reporter),
            Task::Update => self.update(root, list, &reporter),
            Task::Uninstall => self.uninstall(root, list),
        };
        match result {
            Ok(()) => JobOutcome::Done,
            Err(error) if error.is::<Cancelled>() => JobOutcome::Cancelled,
            Err(error) => {
                tracing::error!("{:?} of '{}' failed: {error:#}", self.task, self.app_id);
                JobOutcome::Failed(reporter.failure().unwrap_or_else(|| format!("{error:#}").into()))
            }
        }
    }

    fn install(&self, root: &Path, list: &AppList, host: CpuArch, reporter: &Reporter) -> Result<()> {
        let arch = list
            .manifests
            .apps
            .get(self.app_id.as_ref())
            .and_then(|app| app.best_arch_for(host))
            .with_context(|| format!("{} has no version for this computer", self.app_name))?;
        let clients = HttpClients::from_environment()?;
        install(
            &clients,
            root,
            list,
            &self.app_id,
            &[arch],
            ReinstallPolicy::SkipWhenCurrent,
            reporter,
        )
    }

    fn update(&self, root: &Path, list: &AppList, reporter: &Reporter) -> Result<()> {
        let target = UpdateTarget::App(&self.app_id);
        let plan = update_plan(root, list, target, CpuArch::all())?;
        self.run_cycle(root, list, &plan, reporter)
    }

    fn run_cycle(&self, root: &Path, list: &AppList, plan: &[CycleStep], reporter: &Reporter) -> Result<()> {
        let clients = HttpClients::from_environment()?;
        run_install_cycle(
            &clients,
            root,
            &list.manifests,
            plan,
            ReinstallPolicy::SkipWhenCurrent,
            reporter,
        )
    }

    fn uninstall(&self, root: &Path, list: &AppList) -> Result<()> {
        removal::uninstall(root, &list.manifests, &self.app_id, CpuArch::all())?;
        generate_launchers(root, &list.manifests).map(drop)
    }
}

/// Passes on what the install cycle reports, at a pace a person can read.
struct Reporter {
    cancel: CancelFlag,
    progress: UnboundedSender<Progress>,
    app_name: RefCell<SharedString>,
    last_download_report: Cell<Option<Instant>>,
    failures: RefCell<Vec<String>>,
}

impl Reporter {
    // Why 100 ms: a download reports every few kilobytes, and redrawing for each would cost more
    //      than the download. Ten times a second still looks continuous.
    const DOWNLOAD_REPORT_INTERVAL: Duration = Duration::from_millis(100);

    fn new(cancel: CancelFlag, progress: UnboundedSender<Progress>) -> Self {
        Self {
            cancel,
            progress,
            app_name: RefCell::default(),
            last_download_report: Cell::new(None),
            failures: RefCell::default(),
        }
    }

    /// What went wrong, without the console's wording around it.
    fn failure(&self) -> Option<SharedString> {
        let failures = self.failures.borrow();
        (!failures.is_empty()).then(|| failures.join("\n\n").into())
    }

    fn is_worth_reporting(&self, stage: InstallStage) -> bool {
        if !matches!(stage, InstallStage::Downloading(_)) {
            self.last_download_report.set(None);
            return true;
        }
        let due = self
            .last_download_report
            .get()
            .is_none_or(|last| last.elapsed() >= Self::DOWNLOAD_REPORT_INTERVAL);
        if due {
            self.last_download_report.set(Some(Instant::now()));
        }
        due
    }
}

impl InstallObserver for Reporter {
    fn step_started(&self, _step: &CycleStep, app: &AppDefinition) {
        self.app_name.replace(app.name.clone().into());
    }

    fn stage_changed(&self, stage: InstallStage) {
        if self.is_worth_reporting(stage) {
            // A closed channel means the window is gone, and nobody is left to tell.
            self.progress
                .unbounded_send(Progress {
                    app_name: self.app_name.borrow().clone(),
                    stage,
                })
                .ok();
        }
    }

    fn step_finished(&self, _step: &CycleStep, outcome: &Result<InstallOutcome>) {
        if let Err(error) = outcome
            && !error.is::<Cancelled>()
        {
            self.failures
                .borrow_mut()
                .push(format!("{}: {error:#}", self.app_name.borrow()));
        }
    }

    fn is_cancelled(&self) -> bool {
        self.cancel.is_set()
    }
}
