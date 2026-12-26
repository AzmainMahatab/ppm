//! The frame around every page: title bar, page switch, search, and the bar at the bottom.

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::empty::{Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle};
use gpui_kit::component::input::Input;
use gpui_kit::component::tab::TabBar;
use gpui_kit::component::{
    ActiveTheme as _, Icon, IconName, Sizable as _, StyledExt as _, TitleBar, h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, Context, Focusable as _, InteractiveElement as _, IntoElement, ParentElement as _, Render,
    SharedString, Styled as _, Window, div, px,
};

use super::{FocusSearch, LibraryState, MainWindow, Page, ShowAddApps, ShowMyApps};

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
                div().w(px(220.)).child(
                    Input::new(&self.search)
                        .aria_label("Search apps")
                        .cleanable(true)
                        .prefix(
                            Icon::new(IconName::Search)
                                .small()
                                .text_color(cx.theme().muted_foreground),
                        ),
                ),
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
