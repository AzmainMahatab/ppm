//! The frame around every page: title bar, page switch, search, and the bar at the bottom.

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::empty::{Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle};
use gpui_kit::component::input::Input;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenuItem};
use gpui_kit::component::tab::TabBar;
use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, Sizable as _, StyledExt as _, TitleBar, h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    Anchor, AnyElement, App, ClickEvent, Context, Focusable as _, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, Styled as _, WeakEntity, Window, div, px,
};

use ppm::core::profiles::ProfileId;

use super::{FocusSearch, LibraryState, MainWindow, Page, ShowAddApps, ShowMyApps};

/// The most a profile's name takes from the header. Why 200: about 25 characters, more than a name needs.
const PROFILE_WIDTH: f32 = 200.;

/// A menu's command that does `action` with the window's state.
fn on_window(
    main_window: &WeakEntity<MainWindow>,
    action: impl Fn(&mut MainWindow, &mut Window, &mut Context<'_, MainWindow>) + 'static,
) -> impl Fn(&ClickEvent, &mut Window, &mut App) + 'static {
    let main_window = main_window.clone();
    move |_, window, cx| {
        // An error means the window has closed.
        main_window.update(cx, |this, cx| action(this, window, cx)).ok();
    }
}

impl Render for MainWindow {
    fn render(&mut self, _: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let has_pages = matches!(self.library, LibraryState::Ready(_));
        v_flex()
            .id("main-window")
            .track_focus(&self.focus)
            .size_full()
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .text_sm()
            .on_action(cx.listener(|this, _: &FocusSearch, window, cx| {
                this.search.focus_handle(cx).focus(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ShowMyApps, window, cx| {
                this.show_page(Page::MyApps, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ShowAddApps, window, cx| {
                this.show_page(Page::AddApps, window, cx);
            }))
            .child(TitleBar::new().child(div().text_xs().font_semibold().child(crate::NAME)))
            .when(has_pages, |window| window.child(self.render_header(cx)))
            .child(v_flex().flex_1().min_h_0().child(self.render_page(cx)))
            .child(self.render_activity(cx))
    }
}

impl MainWindow {
    fn render_header(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let selected = Page::ALL
            .iter()
            .position(|&page| page == self.page)
            .expect("invariant: ALL lists every page");
        h_flex()
            .justify_between()
            .gap_4()
            .px_6()
            .py_3()
            .bg(cx.theme().title_bar)
            .child(
                TabBar::new("pages")
                    .segmented()
                    .selected_index(selected)
                    .children(Page::ALL.map(Page::title))
                    .on_click(cx.listener(|this, &index: &usize, window, cx| {
                        this.show_page(Page::ALL[index], window, cx);
                    })),
            )
            .child(
                h_flex()
                    .min_w_0()
                    .gap_3()
                    .children(self.render_profile_switch(cx))
                    .child(
                        div().w(px(220.)).min_w(px(120.)).child(
                            Input::new(&self.search)
                                .aria_label("Search apps")
                                .cleanable(true)
                                .prefix(
                                    Icon::new(IconName::Search)
                                        .small()
                                        .text_color(cx.theme().muted_foreground),
                                ),
                        ),
                    ),
            )
    }

    /// The profile the pages are about, and what can be done with profiles. With only one there is
    /// nothing to choose, and its name says nothing.
    fn render_profile_switch(&self, cx: &mut Context<'_, Self>) -> Option<impl IntoElement + use<>> {
        let profiles = &self.library()?.profiles.as_ref()?.profiles;
        let (current, profile) = self.profile()?;
        let is_only_one = profiles.len() < 2;
        let name = SharedString::from(profile.shown_name(current).to_string());
        let choices: Vec<(ProfileId, SharedString, bool)> = profiles
            .iter()
            .map(|(id, profile)| {
                let name = profile.shown_name(id).to_string();
                (id.clone(), name.into(), id == current)
            })
            .collect();
        let main_window = cx.weak_entity();
        Some(
            Button::new("profile")
                .outline()
                .accessibility_label(format!("Profile: {name}"))
                .max_w(px(PROFILE_WIDTH))
                .when(!is_only_one, |button| {
                    button.child(div().min_w_0().truncate().child(name))
                })
                .icon(IconName::CircleUser)
                // A button with nothing but an icon has no room for it.
                .dropdown_caret(!is_only_one)
                .dropdown_menu_with_anchor(Anchor::TopRight, move |popup, _, _| {
                    let popup = choices.iter().fold(popup, |popup, (id, name, is_current)| {
                        let id = id.clone();
                        let item = PopupMenuItem::new(name.clone()).checked(*is_current);
                        popup.item(item.on_click(on_window(&main_window, move |this, _, cx| {
                            this.switch_profile(id.clone(), cx);
                        })))
                    });
                    popup
                        .separator()
                        .item(
                            PopupMenuItem::new("Edit profile…")
                                .on_click(on_window(&main_window, Self::edit_profile)),
                        )
                        .item(
                            PopupMenuItem::new("Commands and links…")
                                .on_click(on_window(&main_window, Self::choose_who_answers)),
                        )
                        .item(
                            PopupMenuItem::new("New profile…")
                                .on_click(on_window(&main_window, Self::new_profile)),
                        )
                }),
        )
    }

    fn render_page(&self, cx: &mut Context<'_, Self>) -> AnyElement {
        match (&self.library, self.page) {
            // Reading takes a fraction of a second; a placeholder would only flicker.
            (LibraryState::Reading, _) => div().into_any_element(),
            (LibraryState::NotSetUp, _) => self.render_setup(cx).into_any_element(),
            (LibraryState::Unreadable(detail), _) => self.render_unreadable(detail, cx).into_any_element(),
            (LibraryState::Ready(library), Page::MyApps) => self.render_my_apps(library, cx),
            (LibraryState::Ready(library), Page::AddApps) => self.render_add_apps(library, cx),
        }
    }

    fn render_unreadable(&self, detail: &SharedString, cx: &mut Context<'_, Self>) -> impl IntoElement {
        message(
            "The list of apps could not be read",
            detail.clone(),
            Button::new("read-again")
                .primary()
                .label("Try again")
                .on_click(cx.listener(|this, _, window, cx| this.reload(window, cx))),
        )
    }

    /// Shown when a search finds nothing on this page.
    pub(super) fn render_no_match(&self, cx: &mut Context<'_, Self>) -> AnyElement {
        message(
            format!("No app matches \"{}\"", self.query(cx).trim()),
            match self.page {
                Page::MyApps => "It may be among the apps you can add.",
                Page::AddApps => "Search by an app's name or by what it does.",
            },
            match self.page {
                Page::MyApps => Button::new("search-add-apps")
                    .label("Look in Add apps")
                    .on_click(cx.listener(|this, _, window, cx| this.show_page(Page::AddApps, window, cx))),
                Page::AddApps => Button::new("clear-search")
                    .label("Clear search")
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.search
                            .update(cx, |search, cx| search.set_value("", window, cx));
                    })),
            },
        )
        .into_any_element()
    }
}

/// A page with nothing to list: what is the case, what it means, and what to do.
pub(super) fn message(
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
    action: impl IntoElement,
) -> impl IntoElement {
    Empty::new()
        .flex_1()
        .header(
            EmptyHeader::new()
                .title(EmptyTitle::new().child(title.into()))
                .description(EmptyDescription::new().child(description.into())),
        )
        .content(EmptyContent::new().child(action))
}
