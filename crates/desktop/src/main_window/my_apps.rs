//! "My apps": the installed applications, standing side by side as their own icons.

use gpui_kit::TestSupportExt as _;
use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::menu::{ContextMenuExt as _, DropdownMenu as _, PopupMenu, PopupMenuItem};
use gpui_kit::component::scroll::ScrollableElement as _;
use gpui_kit::component::{ActiveTheme as _, Icon, IconName, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    Anchor, AnyElement, Context, InteractiveElement as _, IntoElement, ParentElement as _, Role,
    SharedString, StatefulInteractiveElement as _, Styled as _, WeakEntity, div, img, px,
};

use super::{MainWindow, Page, Request, view};
use crate::jobs::{Job, Task};
use crate::library::{App, Installed, Library};
use ppm::core::profiles::{Profile, ProfileId};

/// In logical pixels. Why 48: the size Windows' own icon views call "medium", which every icon
/// is drawn for.
pub(super) const ICON_SIZE: f32 = 48.;
const TILE_WIDTH: f32 = 136.;

/// The installed applications of `profile` that match `query`, without the parts they only need to
/// run.
pub(super) fn shown<'a>(
    library: &'a Library,
    profile: Option<(&'a ProfileId, &'a Profile)>,
    query: &'a str,
) -> impl Iterator<Item = &'a App> {
    library
        .apps
        .iter()
        .filter(|app| app.installed.is_some() && !app.is_component)
        .filter(move |app| profile.is_none_or(|(_, profile)| profile.uses(&app.id)))
        .filter(move |app| app.matches(query))
}

impl MainWindow {
    pub(super) fn render_my_apps(&self, library: &Library, cx: &mut Context<'_, Self>) -> AnyElement {
        let query = self.query(cx);
        if shown(library, self.profile(), "").next().is_none() {
            return view::message(
                "No apps yet",
                "Apps you add live in this folder, together with their settings.",
                Button::new("go-to-add-apps")
                    .primary()
                    .label("Add apps")
                    .on_click(cx.listener(|this, _, window, cx| this.show_page(Page::AddApps, window, cx))),
            )
            .into_any_element();
        }
        let tiles: Vec<AnyElement> = shown(library, self.profile(), &query)
            .filter_map(|app| Some(self.render_tile(app, app.installed.as_ref()?, cx)))
            .collect();
        if tiles.is_empty() {
            return self.render_no_match(cx);
        }
        let components: Vec<AnyElement> = library
            .apps
            .iter()
            .filter(|app| app.is_component && query.trim().is_empty())
            .filter_map(|app| Some(self.render_component(app, app.installed.as_ref()?, cx)))
            .collect();
        v_flex()
            .id("my-apps")
            .flex_1()
            .min_h_0()
            .track_scroll(&self.my_apps_scroll)
            .overflow_y_scroll()
            .vertical_scrollbar(&self.my_apps_scroll)
            .child(h_flex().flex_wrap().items_start().gap_2().p_4().children(tiles))
            .when(!components.is_empty(), |page| {
                // Why padding around it: a scrolled page's height leaves out its last child's margin.
                page.child(
                    div().px_6().pb_4().child(
                        v_flex()
                            .pt_3()
                            .gap_1()
                            .border_t_1()
                            .border_color(cx.theme().border)
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("Needed by your apps"),
                            )
                            .children(components),
                    ),
                )
            })
            .into_any_element()
    }

    fn render_tile(&self, app: &App, installed: &Installed, cx: &mut Context<'_, Self>) -> AnyElement {
        let id = app.id.clone();
        let is_running = self.is_open(&app.id);
        let menu = AppMenu::new(self, app, installed, cx);
        let theme = cx.theme();
        let tile = v_flex()
            .id(SharedString::from(format!("open-{}", app.id)))
            .role(Role::Button)
            .aria_label(match is_running {
                true => format!("Open {}, running", app.name),
                false => format!("Open {}", app.name),
            })
            .tab_index(0)
            .test_support()
            .w_full()
            .items_center()
            .gap_1()
            .px_2()
            .pt_4()
            .pb_3()
            .rounded(theme.radius_lg)
            .border_1()
            .border_color(theme.transparent)
            .hover(|tile| tile.bg(theme.list_hover))
            .active(|tile| tile.bg(theme.secondary_active))
            .focus_visible(|tile| tile.border_color(theme.ring))
            .on_click(cx.listener(move |this, _, _, cx| this.open(&id, this.profile_id(), cx)))
            .child(render_icon(installed, cx))
            .child(
                div()
                    .h(px(3.))
                    .w(px(18.))
                    .rounded_full()
                    .when(is_running, |mark| mark.bg(theme.primary)),
            )
            .child(
                div()
                    .w_full()
                    .text_center()
                    .font_medium()
                    .line_clamp(2)
                    .child(app.name.clone()),
            )
            .child(self.render_state(app, installed, cx));
        let group = SharedString::from(format!("tile-{}", app.id));
        div()
            .group(group.clone())
            .relative()
            .w(px(TILE_WIDTH))
            .child(tile.context_menu({
                let menu = menu.clone();
                move |popup, _, _| menu.fill(popup)
            }))
            .child(
                div()
                    .absolute()
                    .top_1()
                    .right_1()
                    .occlude()
                    // Quiet until the pointer is near: a row of icons should read as icons.
                    .opacity(0.4)
                    .group_hover(group, |button| button.opacity(1.))
                    .child(menu.button()),
            )
            .into_any_element()
    }

    /// One line on where the application stands: what is happening to it, else what could, else
    /// its version.
    fn render_state(
        &self,
        app: &App,
        installed: &Installed,
        cx: &Context<'_, Self>,
    ) -> impl IntoElement + use<> {
        let theme = cx.theme();
        let (text, color): (SharedString, _) = if let Some(state) = self.job_state(&app.id) {
            (state, theme.primary)
        } else if self.opening.contains(&app.id) {
            ("Opening".into(), theme.primary)
        } else if let Some(version) = self.newer_version(&app.id) {
            (format!("Update to {version}").into(), theme.primary)
        } else if self.is_open(&app.id) {
            ("Running".into(), theme.muted_foreground)
        } else if let Some(withheld) = &app.withheld {
            (withheld.clone(), theme.muted_foreground)
        } else {
            (
                installed.version.clone().unwrap_or_default(),
                theme.muted_foreground,
            )
        };
        div()
            .w_full()
            .min_h_4()
            .text_center()
            .text_xs()
            .truncate()
            .text_color(color)
            .child(text)
    }

    fn render_component(&self, app: &App, installed: &Installed, cx: &mut Context<'_, Self>) -> AnyElement {
        h_flex()
            .justify_between()
            .gap_4()
            .child(div().min_w_0().truncate().child(app.name.clone()))
            .child(
                h_flex()
                    .flex_none()
                    .gap_2()
                    .child(self.render_state(app, installed, cx))
                    .child(AppMenu::new(self, app, installed, cx).button()),
            )
            .into_any_element()
    }
}

fn render_icon(installed: &Installed, cx: &Context<'_, MainWindow>) -> AnyElement {
    match &installed.icon {
        Some(icon) => img(icon.clone()).size(px(ICON_SIZE)).into_any_element(),
        None => h_flex()
            .size(px(ICON_SIZE))
            .justify_center()
            .rounded(cx.theme().radius_lg)
            .bg(cx.theme().secondary)
            .child(
                Icon::new(IconName::SquareTerminal)
                    .size_6()
                    .text_color(cx.theme().muted_foreground),
            )
            .into_any_element(),
    }
}

/// The commands for one installed application.
#[derive(Clone)]
struct AppMenu {
    window: WeakEntity<MainWindow>,
    app: App,
    installed: Installed,
    newer_version: Option<SharedString>,
    profile: Option<ProfileId>,
    /// Whether another profile uses it too.
    is_shared: bool,
    /// A job is working on it: starting or changing it now would get in the way.
    is_busy: bool,
}

impl AppMenu {
    fn new(window: &MainWindow, app: &App, installed: &Installed, cx: &Context<'_, MainWindow>) -> Self {
        Self {
            window: cx.weak_entity(),
            app: app.clone(),
            installed: installed.clone(),
            newer_version: window.newer_version(&app.id).cloned(),
            profile: window.profile_id(),
            is_shared: window.is_shared(&app.id),
            is_busy: window.job_of(&app.id).is_some(),
        }
    }

    fn button(self) -> impl IntoElement {
        let label = format!("More for {}", self.app.name);
        Button::new(SharedString::from(format!("menu-{}", self.app.id)))
            .ghost()
            .xsmall()
            .icon(IconName::Ellipsis)
            .accessibility_label(label)
            .dropdown_menu_with_anchor(Anchor::TopRight, move |popup, _, _| self.fill(popup))
    }

    fn fill(&self, popup: PopupMenu) -> PopupMenu {
        let directory = self.installed.directory.clone();
        popup
            .when(!self.app.is_component, |popup| {
                popup.item(self.item(
                    "Open",
                    Request::Open {
                        app_id: self.app.id.clone(),
                        profile: self.profile.clone(),
                    },
                ))
            })
            .when_some(self.newer_version.as_ref(), |popup, version| {
                popup.item(self.item(
                    format!("Update to {version}"),
                    Request::Run(self.job(Task::Update)),
                ))
            })
            .item(
                PopupMenuItem::new("Show in File Explorer").on_click(move |_, _, cx| {
                    cx.open_with_system(&directory);
                }),
            )
            .when_some(self.app.homepage.clone(), |popup, homepage| {
                popup.item(PopupMenuItem::link("Website", homepage))
            })
            .separator()
            .when(self.is_shared, |popup| {
                popup.item(self.item("Remove from this profile", Request::Run(self.job(Task::Remove))))
            })
            .item(
                self.item("Uninstall…", Request::Run(self.job(Task::Uninstall)))
                    .danger(),
            )
    }

    fn job(&self, task: Task) -> Job {
        Job {
            app_id: self.app.id.clone(),
            app_name: self.app.name.clone(),
            task,
            profile: self.profile.clone(),
        }
    }

    fn item(&self, label: impl Into<SharedString>, request: Request) -> PopupMenuItem {
        let main_window = self.window.clone();
        PopupMenuItem::new(label)
            .disabled(self.is_busy)
            .on_click(move |_, window, cx| {
                // An error means the window has closed.
                main_window
                    .update(cx, |this, cx| this.choose(request.clone(), window, cx))
                    .ok();
            })
    }
}
