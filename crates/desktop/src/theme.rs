//! The window's colours, following the system's light or dark setting.

use std::rc::Rc;

use gpui_kit::App;
use gpui_kit::component::{Theme, ThemeSet};

const THEME: &str = include_str!("../assets/theme.json");

pub(crate) fn init(cx: &mut App) {
    let set: ThemeSet = serde_json::from_str(THEME).expect("invariant: the embedded theme is valid");
    let (dark, light): (Vec<_>, Vec<_>) = set.themes.into_iter().partition(|theme| theme.mode.is_dark());
    let only = |themes: Vec<_>| {
        themes
            .into_iter()
            .next()
            .expect("invariant: the embedded theme has a light and a dark variant")
    };
    Theme::update(cx, |theme| {
        theme.light_theme = Rc::new(only(light));
        theme.dark_theme = Rc::new(only(dark));
    });
    Theme::sync_system_appearance(None, cx);
}
