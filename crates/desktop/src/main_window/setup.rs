//! The first start: the folder holds no applications and no list of them yet.

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::{Context, IntoElement};

use super::{MainWindow, Request, view};

impl MainWindow {
    pub(super) fn render_setup(&self, cx: &mut Context<'_, Self>) -> impl IntoElement {
        view::message(
            "Keep your apps in this folder",
            "Apps, their settings and your files will all live here. Move the folder to another drive \
             or computer and everything comes along.",
            Button::new("set-up")
                .primary()
                .label("Set up this folder")
                .loading(self.is_setting_up)
                .on_click(cx.listener(|this, _, window, cx| this.request(Request::SetUp, window, cx))),
        )
    }
}
