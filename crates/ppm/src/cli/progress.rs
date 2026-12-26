//! The console's view of an install cycle: a bar for each download.

use std::cell::RefCell;

use indicatif::{ProgressBar, ProgressStyle};
use ppm::core::config::AppDefinition;
use ppm::package::downloader::DownloadProgress;
use ppm::package::install::{CycleStep, InstallObserver, InstallOutcome, InstallStage};

#[derive(Default)]
pub(crate) struct ConsoleProgress {
    name: RefCell<String>,
    bar: RefCell<Option<ProgressBar>>,
}

impl ConsoleProgress {
    fn show(&self, progress: DownloadProgress) {
        self.bar
            .borrow_mut()
            .get_or_insert_with(|| download_bar(progress.total, &self.name.borrow()))
            .set_position(progress.received);
    }

    fn close(&self) {
        if let Some(bar) = self.bar.take() {
            bar.finish_with_message(format!("  ✓ Downloaded {}", self.name.borrow()));
        }
    }
}

impl InstallObserver for ConsoleProgress {
    fn step_started(&self, step: &CycleStep, app: &AppDefinition) {
        self.name.replace(format!("{} ({})", app.name, step.arch));
    }

    fn stage_changed(&self, stage: InstallStage) {
        match stage {
            InstallStage::CheckingRelease => {}
            InstallStage::Downloading(progress) => self.show(progress),
            InstallStage::Unpacking => self.close(),
        }
    }

    fn step_finished(&self, _step: &CycleStep, _outcome: &anyhow::Result<InstallOutcome>) {
        // A bar still open here belongs to a download that failed.
        if let Some(bar) = self.bar.take() {
            bar.abandon();
        }
    }
}

fn download_bar(expected_len: Option<u64>, name: &str) -> ProgressBar {
    let bar = ProgressBar::new(expected_len.unwrap_or(0));
    bar.set_style(
        ProgressStyle::default_bar()
            .template("{msg}\n[{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta})")
            .expect("invariant: hard-coded progress template is valid")
            .progress_chars("#>-"),
    );
    bar.set_message(format!("  • Downloading {name}"));
    bar
}
