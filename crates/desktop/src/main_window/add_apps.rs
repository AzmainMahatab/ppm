//! "Add apps": everything the catalog and the user's own list offer, as a list to read.

use gpui_kit::TestSupportExt as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{ActiveTheme as _, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::{
    AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, SharedString,
    StatefulInteractiveElement as _, Styled as _, div, px,
};

use super::{Catalog, MainWindow, Request, view};
use crate::jobs::{Job, Task};
use crate::library::{App, Library};

/// The lane every row's button or state stands in, so that they line up.
const ACTION_WIDTH: f32 = 150.;

impl MainWindow {
    pub(super) fn render_add_apps(&self, library: &Library, cx: &mut Context<'_, Self>) -> AnyElement {
        if library.apps.iter().all(|app| app.is_component) {
            return self.render_no_list(cx);
        }
        let query = self.query(cx);
        let rows: Vec<AnyElement> = library
            .apps
            .iter()
            .filter(|app| !app.is_component && app.matches(&query))
            .map(|app| self.render_row(app, cx))
            .collect();
        if rows.is_empty() {
            return self.render_no_match(cx);
        }
        v_flex()
            .id("add-apps")
            .flex_1()
            .min_h_0()
            .track_scroll(&self.add_apps_scroll)
            .overflow_y_scroll()
            .vertical_scrollbar(&self.add_apps_scroll)
            .child(v_flex().px_6().py_2().children(rows))
            .into_any_element()
    }

    /// Shown until the first list of apps has arrived.
    fn render_no_list(&self, cx: &mut Context<'_, Self>) -> AnyElement {
        let is_refreshing = matches!(self.catalog, Catalog::Refreshing);
        let (title, description): (_, SharedString) = match &self.catalog {
            Catalog::Refreshing => (
                "Getting the list of apps",
                "It is downloaded once and then kept in this folder.".into(),
            ),
            Catalog::Unreachable(detail) => ("The list of apps could not be downloaded", detail.clone()),
            Catalog::NotRefreshed | Catalog::Refreshed(_) => (
                "There is no list of apps yet",
                "Download it to see what you can add.".into(),
            ),
        };
        view::message(
            title,
            description,
            Button::new("refresh-catalog")
                .primary()
                .label("Get the list")
                .loading(is_refreshing)
                .on_click(cx.listener(|this, _, window, cx| {
                    this.request(Request::RefreshCatalog, window, cx);
                })),
        )
        .into_any_element()
    }

    fn render_row(&self, app: &App, cx: &mut Context<'_, Self>) -> AnyElement {
        let action = self.render_action(app, cx);
        h_flex()
            .id(SharedString::from(format!("app-{}", app.id)))
            .test_support()
            .gap_4()
            .py_3()
            .border_b_1()
            .border_color(cx.theme().border)
            .child(
                v_flex()
                    .flex_1()
                    .min_w_0()
                    .child(div().font_semibold().child(app.name.clone()))
                    .child(
                        div()
                            .text_color(cx.theme().muted_foreground)
                            .child(app.description.clone()),
                    ),
            )
            .child(
                h_flex()
                    .flex_none()
                    .w(px(ACTION_WIDTH))
                    .min_h_6()
                    .justify_end()
                    .gap_2()
                    .child(action),
            )
            .into_any_element()
    }

    fn render_action(&self, app: &App, cx: &mut Context<'_, Self>) -> AnyElement {
        let state = |text: SharedString| {
            div()
                .text_color(cx.theme().muted_foreground)
                .child(text)
                .into_any_element()
        };
        if self.queue.iter().any(|job| job.app_id == app.id) {
            let id = app.id.clone();
            return h_flex()
                .gap_2()
                .child(state("Waiting".into()))
                .child(
                    Button::new(SharedString::from(format!("withdraw-{}", app.id)))
                        .small()
                        .outline()
                        .label("Cancel")
                        .accessibility_label(format!("Cancel {}", app.name))
                        .on_click(cx.listener(move |this, _, _, cx| this.withdraw(&id, cx))),
                )
                .into_any_element();
        }
        if let Some(job_state) = self.job_state(&app.id) {
            return state(job_state);
        }
        // Without profiles every installed application is in use.
        let is_used = self.profile().is_none_or(|(_, profile)| profile.uses(&app.id));
        if app.installed.is_some() {
            return match is_used {
                true => state("Installed".into()),
                // Its files are here for another profile already.
                false => self.render_job_button("add", "Add", Task::Add, app, cx),
            };
        }
        if let Some(withheld) = &app.withheld {
            return state(withheld.clone());
        }
        if !app.is_available {
            return state("Not for this computer".into());
        }
        self.render_job_button("install", "Install", Task::Install, app, cx)
    }

    fn render_job_button(
        &self,
        id: &'static str,
        label: &'static str,
        task: Task,
        app: &App,
        cx: &mut Context<'_, Self>,
    ) -> AnyElement {
        let job = Job {
            app_id: app.id.clone(),
            app_name: app.name.clone(),
            task,
            profile: self.profile_id(),
        };
        Button::new(SharedString::from(format!("{id}-{}", app.id)))
            .small()
            .outline()
            .label(label)
            .accessibility_label(format!("{label} {}", app.name))
            .on_click(cx.listener(move |this, _, window, cx| {
                this.choose(Request::Run(job.clone()), window, cx);
            }))
            .into_any_element()
    }
}
