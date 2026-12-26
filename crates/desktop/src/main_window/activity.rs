//! The bar at the bottom: what is happening, what went wrong, or else what could be done. It is
//! always there and always as high, so that nothing above it moves when work starts or ends.

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::progress::Progress as ProgressBar;
use gpui_kit::component::{ActiveTheme as _, Disableable as _, Icon, IconName, Sizable as _, h_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, SharedString, Styled as _,
    div, px,
};
use ppm::package::downloader::DownloadProgress;
use ppm::package::install::InstallStage;

use super::{ActiveJob, LibraryState, MainWindow, Problem, Updates, dialogs};
use crate::jobs::Task;

const HEIGHT: f32 = 44.;

impl MainWindow {
    pub(super) fn render_activity(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let bar = h_flex()
            .id("activity")
            .relative()
            .flex_none()
            .h(px(HEIGHT))
            .px_6()
            .gap_4()
            .justify_between()
            .bg(cx.theme().status_bar)
            .border_t_1()
            .border_color(cx.theme().status_bar_border);
        if let Some(active) = &self.active {
            return self.render_active(bar, active, cx);
        }
        if let Some(problem) = self.problems.front() {
            return bar.children(self.render_problem(problem, cx));
        }
        bar.child(self.render_root(cx)).children(self.render_updates(cx))
    }

    fn render_active(
        &self,
        bar: gpui_kit::Stateful<gpui_kit::Div>,
        active: &ActiveJob,
        cx: &mut Context<'_, Self>,
    ) -> gpui_kit::Stateful<gpui_kit::Div> {
        let share = active.downloaded_share();
        let waiting = self.queue.len();
        bar.child(
            // Drawn over the bar's upper edge, where it takes no room.
            div().absolute().top_0().left_0().right_0().child(
                ProgressBar::new("job-progress")
                    .h(px(3.))
                    .rounded_none()
                    .accessibility_label(active.describe())
                    .value(share.unwrap_or_default() * 100.)
                    .loading(share.is_none()),
            ),
        )
        .child(
            h_flex()
                .min_w_0()
                .gap_4()
                .child(div().min_w_0().truncate().child(active.describe()))
                .when(waiting > 0, |line| {
                    line.child(
                        div()
                            .flex_none()
                            .text_color(cx.theme().muted_foreground)
                            .child(format!("{waiting} more waiting")),
                    )
                }),
        )
        .when(active.job.task != Task::Uninstall, |bar| {
            bar.child(
                Button::new("cancel-job")
                    .small()
                    .outline()
                    .label("Cancel")
                    .disabled(!active.can_be_cancelled())
                    .on_click(cx.listener(|this, _, _, cx| this.cancel_active(cx))),
            )
        })
    }

    fn render_problem(&self, problem: &Problem, cx: &mut Context<'_, Self>) -> [AnyElement; 2] {
        let shown = problem.clone();
        [
            h_flex()
                .min_w_0()
                .gap_2()
                .child(
                    Icon::new(IconName::CircleAlert)
                        .small()
                        .text_color(cx.theme().danger),
                )
                .child(div().min_w_0().truncate().child(problem.title.clone()))
                .into_any_element(),
            h_flex()
                .flex_none()
                .gap_2()
                .child(
                    Button::new("problem-details")
                        .small()
                        .outline()
                        .label("Details")
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.problems.pop_front();
                            dialogs::show_problem(shown.clone(), cx.weak_entity(), window, cx);
                            cx.notify();
                        })),
                )
                .child(
                    Button::new("dismiss-problem")
                        .small()
                        .ghost()
                        .icon(IconName::Close)
                        .accessibility_label("Dismiss")
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.problems.pop_front();
                            cx.notify();
                        })),
                )
                .into_any_element(),
        ]
    }

    /// The folder everything lives in, which opens in Explorer.
    fn render_root(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        // The button's own padding would set its icon in from the edge everything else keeps to.
        div().min_w_0().ml_neg_2().child(
            Button::new("open-root")
                .small()
                .ghost()
                .icon(IconName::FolderOpen)
                .label(self.root.display().to_string())
                .accessibility_label("Open the folder your apps are in")
                .on_click(cx.listener(|this, _, _, cx| cx.open_with_system(&this.root))),
        )
    }

    fn render_updates(&self, cx: &mut Context<'_, Self>) -> Option<AnyElement> {
        let LibraryState::Ready(library) = &self.library else {
            return None;
        };
        if library.apps.iter().all(|app| app.installed.is_none()) {
            return None;
        }
        let check = |label: &'static str| {
            Button::new("check-for-updates")
                .small()
                .outline()
                .label(label)
                .on_click(cx.listener(|this, _, window, cx| this.check_for_updates(window, cx)))
        };
        let found = |text: SharedString| {
            div()
                .flex_none()
                .text_color(cx.theme().muted_foreground)
                .child(text)
        };
        let updates = h_flex().flex_none().gap_3();
        Some(
            match &self.updates {
                Updates::NotChecked => updates.child(check("Check for updates")),
                Updates::Checking => updates.child(check("Checking for updates").loading(true)),
                Updates::Checked(available) if available.is_empty() => updates
                    .child(found("No updates found".into()))
                    .child(check("Check again")),
                Updates::Checked(available) => updates
                    .child(found(match available.len() {
                        1 => "1 update".into(),
                        count => format!("{count} updates").into(),
                    }))
                    .child(
                        Button::new("update-all")
                            .small()
                            .primary()
                            .label(match available.len() {
                                1 => "Update",
                                _ => "Update all",
                            })
                            .on_click(cx.listener(|this, _, window, cx| this.update_all(window, cx))),
                    ),
            }
            .into_any_element(),
        )
    }

    /// The few words that stand beside an application while a job works on it or waits to.
    pub(super) fn job_state(&self, app_id: &str) -> Option<SharedString> {
        let job = self.job_of(app_id)?;
        let Some(active) = self.active.as_ref().filter(|active| active.job == *job) else {
            return Some("Waiting".into());
        };
        let verb = match job.task {
            Task::Install => "Installing",
            Task::Update => "Updating",
            Task::Uninstall => "Uninstalling",
        };
        // Whole percents of what is downloading now, which may be something the application needs.
        let percent = active.downloaded_share().map(|share| (share * 100.) as u32);
        Some(match percent {
            Some(percent) => format!("{verb}, {percent}%").into(),
            None => verb.into(),
        })
    }
}

impl ActiveJob {
    /// How much of the current download has arrived, from 0 to 1; `None` when nothing measurable
    /// is happening.
    fn downloaded_share(&self) -> Option<f32> {
        match self.progress.as_ref()?.stage {
            InstallStage::Downloading(DownloadProgress {
                received,
                total: Some(total),
            }) if total > 0 => Some((received as f64 / total as f64) as f32),
            _ => None,
        }
    }

    fn describe(&self) -> SharedString {
        if self.cancel.is_set() {
            return format!("Cancelling {}", self.job.app_name).into();
        }
        let Some(progress) = &self.progress else {
            return match self.job.task {
                Task::Install => format!("Installing {}", self.job.app_name),
                Task::Update => format!("Updating {}", self.job.app_name),
                Task::Uninstall => format!("Uninstalling {}", self.job.app_name),
            }
            .into();
        };
        let name = &progress.app_name;
        match progress.stage {
            InstallStage::CheckingRelease => format!("Looking up the latest version of {name}"),
            InstallStage::Downloading(DownloadProgress {
                received,
                total: Some(total),
            }) => format!(
                "Downloading {name}, {} of {}",
                megabytes(received),
                megabytes(total)
            ),
            InstallStage::Downloading(DownloadProgress {
                received,
                total: None,
            }) => {
                format!("Downloading {name}, {}", megabytes(received))
            }
            InstallStage::Unpacking => format!("Unpacking {name}"),
        }
        .into()
    }
}

fn megabytes(bytes: u64) -> String {
    let megabytes = bytes as f64 / 1_000_000.;
    match megabytes < 10. {
        true => format!("{megabytes:.1} MB"),
        false => format!("{megabytes:.0} MB"),
    }
}
