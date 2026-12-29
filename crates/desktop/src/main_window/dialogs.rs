//! The questions and explanations that need an answer before anything else goes on.

use gpui_kit::component::WindowExt as _;
use gpui_kit::component::button::ButtonVariant;
use gpui_kit::{App, Context, SharedString, WeakEntity, Window};

use super::{MainWindow, Problem, Request};
use crate::jobs::{Job, Task};

impl MainWindow {
    /// Carries out what the user chose, after making sure of it where that is needed.
    pub(super) fn choose(&mut self, request: Request, window: &mut Window, cx: &mut Context<'_, Self>) {
        let Request::Run(job) = &request else {
            return self.request(request, window, cx);
        };
        match job.task {
            // Leaving a profile keeps the files, and what was saved there, and can be undone at once.
            Task::Install | Task::Add | Task::Remove => self.request(request, window, cx),
            // Windows does not replace or remove the files of a running application.
            Task::Update if self.is_running(&job.app_id) => {
                close_first(&job.app_name, "update", window, cx);
            }
            Task::Uninstall if self.is_running(&job.app_id) => {
                close_first(&job.app_name, "uninstall", window, cx);
            }
            Task::Update => self.request(request, window, cx),
            Task::Uninstall => {
                let is_shared = self.is_shared(&job.app_id);
                confirm_uninstall(job.clone(), is_shared, cx.weak_entity(), window, cx);
            }
        }
    }
}

fn confirm_uninstall(
    job: Job,
    is_shared: bool,
    main_window: WeakEntity<MainWindow>,
    window: &mut Window,
    cx: &mut App,
) {
    let kept = "Its settings and your files stay in the Profiles folder, ready if you install it again.";
    let description = SharedString::from(match is_shared {
        true => format!("It is removed from all your profiles. {kept}"),
        false => kept.to_string(),
    });
    window.open_alert_dialog(cx, move |dialog, _, _| {
        let (job, main_window) = (job.clone(), main_window.clone());
        dialog
            .title(format!("Uninstall {}?", job.app_name))
            .description(description.clone())
            .ok_text("Uninstall")
            .ok_variant(ButtonVariant::Danger)
            .show_cancel(true)
            .on_ok(move |_, window, cx| {
                let request = Request::Run(job.clone());
                // An error means the window has closed, as below.
                main_window
                    .update(cx, |this, cx| this.request(request, window, cx))
                    .ok();
                true
            })
    });
}

/// Says that `names` must be closed before `task` can happen.
pub(super) fn close_first(names: &str, task: &'static str, window: &mut Window, cx: &mut App) {
    let names = SharedString::from(names.to_string());
    window.open_alert_dialog(cx, move |dialog, _, _| {
        dialog
            .title(format!("Close {names} first"))
            .description(format!(
                "Windows keeps the files of a running app locked. Close it, then {task} it."
            ))
            .ok_text("OK")
    });
}

pub(super) fn show_problem(
    problem: Problem,
    main_window: WeakEntity<MainWindow>,
    window: &mut Window,
    cx: &mut App,
) {
    window.open_alert_dialog(cx, move |dialog, _, _| {
        let (retry, main_window) = (problem.retry.clone(), main_window.clone());
        dialog
            .title(problem.title.clone())
            .description(problem.detail.clone())
            .ok_text("Try again")
            .cancel_text("Close")
            .show_cancel(true)
            .on_ok(move |_, window, cx| {
                main_window
                    .update(cx, |this, cx| this.request(retry.clone(), window, cx))
                    .ok();
                true
            })
    });
}

pub(super) fn confirm_closing(
    job: &Job,
    main_window: WeakEntity<MainWindow>,
    window: &mut Window,
    cx: &mut App,
) {
    let doing = match job.task {
        Task::Install => "installed",
        Task::Add => "added",
        Task::Remove => "removed",
        Task::Update => "updated",
        Task::Uninstall => "uninstalled",
    };
    let title = SharedString::from(format!("{} is still being {doing}", job.app_name));
    window.open_alert_dialog(cx, move |dialog, _, _| {
        let main_window = main_window.clone();
        dialog
            .title(title.clone())
            .description("Stopping now leaves your apps as they were.")
            .ok_text("Stop and close")
            .cancel_text("Keep going")
            .show_cancel(true)
            .on_ok(move |_, window, cx| {
                main_window
                    .update(cx, |this, cx| this.close_after_job(window, cx))
                    .ok();
                true
            })
    });
}
