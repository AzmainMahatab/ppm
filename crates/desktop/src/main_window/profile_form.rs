//! The form that creates or changes a profile: its name, its badge, its applications, and whether
//! it is the default one.

use std::collections::BTreeSet;
use std::rc::Rc;

use gpui_kit::component::button::{Button, ButtonVariants as _};
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::dialog::DialogFooter;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Selectable as _, WindowExt as _, h_flex, v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, InteractiveElement as _, IntoElement,
    ParentElement as _, Render, SharedString, Styled as _, Subscription, Window, div, px, rgb,
};
use ppm::core::profiles::{Badge, BadgeColor, BadgeLabel, ColorBadge, IconBadge, Profile, ProfileId};
use ppm::engine::profiles::ProfileEdit;

use super::{MainWindow, Request, my_apps};

/// The colours offered, far enough apart to be told from each other on a taskbar button.
const COLORS: [(&str, &str); 8] = [
    ("Blue", "#2563eb"),
    ("Teal", "#0d9488"),
    ("Green", "#16a34a"),
    ("Amber", "#d97706"),
    ("Red", "#dc2626"),
    ("Pink", "#db2777"),
    ("Purple", "#7c3aed"),
    ("Grey", "#475569"),
];

/// What the badge shows, apart from its label.
#[derive(Clone, PartialEq)]
enum Mark {
    /// The mark of every portable application.
    Standard,
    Color(BadgeColor),
    /// A picture named in the file. The form keeps it but does not choose one.
    Picture(IconBadge),
}

struct MarkChoice {
    id: &'static str,
    name: SharedString,
    mark: Mark,
}

struct AppChoice {
    id: SharedString,
    name: SharedString,
    was_used: bool,
}

struct ProfileForm {
    /// The profile being changed, or `None` for a new one.
    id: Option<ProfileId>,
    name: Entity<InputState>,
    label: Entity<InputState>,
    marks: Vec<MarkChoice>,
    mark: Mark,
    apps: Vec<AppChoice>,
    used: BTreeSet<SharedString>,
    was_default: bool,
    is_default: bool,
    error: Option<SharedString>,
    _subscriptions: [Subscription; 2],
}

impl MainWindow {
    /// Asks for the settings of the profile shown.
    pub(super) fn edit_profile(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.open_profile_form(self.profile_id(), window, cx);
    }

    pub(super) fn new_profile(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.open_profile_form(None, window, cx);
    }

    fn open_profile_form(&mut self, id: Option<ProfileId>, window: &mut Window, cx: &mut Context<'_, Self>) {
        let Some(library) = self.library() else {
            return;
        };
        let Some(profiles) = &library.profiles else {
            return;
        };
        let profile = id.as_ref().and_then(|id| profiles.profiles.get(id));
        let was_default = id.as_ref() == Some(profiles.default_profile().0);
        let apps: Vec<AppChoice> = my_apps::shown(library, None, "")
            .map(|app| AppChoice {
                id: app.id.clone(),
                name: app.name.clone(),
                was_used: profile.is_some_and(|profile| profile.uses(&app.id)),
            })
            .collect();
        let profile = profile.cloned().unwrap_or_default();
        let form = cx.new(|cx| ProfileForm::new(id, &profile, was_default, apps, window, cx));
        show(&form, cx.weak_entity(), window, cx);
    }
}

fn show(
    form: &Entity<ProfileForm>,
    main_window: gpui_kit::WeakEntity<MainWindow>,
    window: &mut Window,
    cx: &mut App,
) {
    let title = match form.read(cx).id {
        Some(_) => "Edit profile",
        None => "New profile",
    };
    let save = {
        let form = form.clone();
        // Whether the form was in order, so that the dialog can close.
        Rc::new(move |window: &mut Window, cx: &mut App| {
            let Some(edit) = form.update(cx, |form, cx| form.finish(cx)) else {
                return false;
            };
            let request = Request::SaveProfile {
                id: form.read(cx).id.clone(),
                edit,
            };
            // An error means the window has closed.
            main_window
                .update(cx, |this, cx| this.request(request, window, cx))
                .ok();
            true
        })
    };
    let name = form.read(cx).name.clone();
    let form = form.clone();
    window.open_dialog(cx, move |dialog, _, cx| {
        let error = form.read(cx).error.clone();
        let (on_enter, on_click) = (save.clone(), save.clone());
        dialog
            .title(title)
            .on_ok(move |_, window, cx| on_enter(window, cx))
            .child(form.clone())
            .footer(
                DialogFooter::new()
                    // Beside the buttons it is in sight wherever the form is scrolled to.
                    .children(error.map(|error| {
                        div()
                            .id("profile-error")
                            .flex_1()
                            .text_sm()
                            .text_color(cx.theme().danger)
                            .child(error)
                    }))
                    .child(
                        Button::new("cancel-profile")
                            .outline()
                            .label("Cancel")
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(Button::new("save-profile").primary().label("Save").on_click(
                        move |_, window, cx| {
                            if on_click(window, cx) {
                                window.close_dialog(cx);
                            }
                        },
                    )),
            )
    });
    name.update(cx, |name, cx| name.focus(window, cx));
}

impl ProfileForm {
    fn new(
        id: Option<ProfileId>,
        profile: &Profile,
        was_default: bool,
        apps: Vec<AppChoice>,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> Self {
        let shown_name = id
            .as_ref()
            .map(|id| profile.shown_name(id).to_string())
            .unwrap_or_default();
        let (mark, label) = match profile.badge.clone() {
            None => (Mark::Standard, String::new()),
            Some(Badge::Color(ColorBadge { color, label })) => {
                (Mark::Color(color), label.map(String::from).unwrap_or_default())
            }
            Some(Badge::Icon(icon)) => (Mark::Picture(icon), String::new()),
        };
        let name = cx.new(|cx| InputState::new(window, cx).default_value(shown_name));
        let label = cx.new(|cx| InputState::new(window, cx).default_value(label));
        // What was wrong is being put right.
        let subscriptions = [&name, &label].map(|input| {
            cx.subscribe(input, |this, _, event, cx| {
                if matches!(event, InputEvent::Change) {
                    this.error = None;
                    cx.notify();
                }
            })
        });
        Self {
            id,
            name,
            label,
            marks: marks(&mark),
            mark,
            used: apps
                .iter()
                .filter(|app| app.was_used)
                .map(|app| app.id.clone())
                .collect(),
            apps,
            was_default,
            is_default: was_default,
            error: None,
            _subscriptions: subscriptions,
        }
    }

    /// What to save, or `None` after saying what is not in order.
    fn finish(&mut self, cx: &mut Context<'_, Self>) -> Option<ProfileEdit> {
        match self.edit(cx) {
            Ok(edit) => Some(edit),
            Err(error) => {
                self.error = Some(error);
                cx.notify();
                None
            }
        }
    }

    fn edit(&self, cx: &App) -> Result<ProfileEdit, SharedString> {
        let name = self.name.read(cx).value().trim().to_string();
        if name.is_empty() {
            return Err("Give the profile a name.".into());
        }
        let label = self.label.read(cx).value().trim().to_string();
        let badge = match &self.mark {
            Mark::Standard => None,
            Mark::Picture(icon) => Some(Badge::Icon(icon.clone())),
            Mark::Color(color) => Some(Badge::Color(ColorBadge {
                color: color.clone(),
                label: (!label.is_empty())
                    .then(|| BadgeLabel::try_from(label))
                    .transpose()
                    .map_err(|_| "The badge has room for 1 or 2 characters.")?,
            })),
        };
        let changed = |is_added: bool| {
            self.apps
                .iter()
                .filter(|app| app.was_used != is_added && self.used.contains(&app.id) == is_added)
                .map(|app| app.id.to_string())
                .collect()
        };
        Ok(ProfileEdit {
            name,
            badge,
            added: changed(true),
            removed: changed(false),
            is_default: self.is_default,
        })
    }

    fn render_marks(&self, cx: &mut Context<'_, Self>) -> impl IntoElement + use<> {
        let choices: Vec<AnyElement> = self
            .marks
            .iter()
            .map(|choice| {
                let mark = choice.mark.clone();
                let is_chosen = mark == self.mark;
                Button::new(choice.id)
                    .outline()
                    .accessibility_label(format!("Badge: {}", choice.name))
                    .tooltip(choice.name.clone())
                    .selected(is_chosen)
                    .when(is_chosen, |button| button.border_color(cx.theme().primary))
                    .map(|button| match &choice.mark {
                        Mark::Color(color) => {
                            button.child(div().size_4().rounded_full().bg(rgb(color.as_number())))
                        }
                        Mark::Standard | Mark::Picture(_) => button.label(choice.name.clone()),
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.mark = mark.clone();
                        cx.notify();
                    }))
                    .into_any_element()
            })
            .collect();
        h_flex().flex_wrap().gap_1().children(choices)
    }

    fn render_apps(&self, cx: &mut Context<'_, Self>) -> impl IntoElement + use<> {
        let choices: Vec<AnyElement> = self
            .apps
            .iter()
            .map(|app| {
                let id = app.id.clone();
                Checkbox::new(SharedString::from(format!("use-{id}")))
                    .label(app.name.clone())
                    .checked(self.used.contains(&id))
                    .on_change(cx.listener(move |this, is_used: &bool, _, cx| {
                        match is_used {
                            true => this.used.insert(id.clone()),
                            false => this.used.remove(&id),
                        };
                        cx.notify();
                    }))
                    .into_any_element()
            })
            .collect();
        v_flex().gap_2().children(choices)
    }
}

/// Every mark that can be chosen: the standard one, the colours, and the one in use if it is
/// another.
fn marks(current: &Mark) -> Vec<MarkChoice> {
    let standard = MarkChoice {
        id: "badge-standard",
        name: "Standard".into(),
        mark: Mark::Standard,
    };
    let colors = COLORS.map(|(name, color)| MarkChoice {
        id: name,
        name: name.into(),
        mark: Mark::Color(
            BadgeColor::try_from(color.to_string()).expect("invariant: the colours offered are written out"),
        ),
    });
    let mut marks: Vec<MarkChoice> = std::iter::once(standard).chain(colors).collect();
    if marks.iter().all(|choice| choice.mark != *current) {
        marks.push(MarkChoice {
            id: "badge-current",
            name: match current {
                Mark::Color(color) => String::from(color.clone()).into(),
                Mark::Standard | Mark::Picture(_) => "Picture".into(),
            },
            mark: current.clone(),
        });
    }
    marks
}

/// A field with its name above it.
fn field(name: &'static str, control: impl IntoElement) -> impl IntoElement {
    v_flex().gap_1().child(div().text_sm().child(name)).child(control)
}

impl Render for ProfileForm {
    fn render(&mut self, _: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        v_flex()
            .gap_3()
            .text_sm()
            .child(field("Name", Input::new(&self.name).aria_label("Name")))
            .child(
                Checkbox::new("default-profile")
                    .label("Use as the default profile")
                    .checked(self.is_default)
                    // There is always a default one: it changes when another takes its place.
                    .disabled(self.was_default)
                    .on_change(cx.listener(|this, is_default: &bool, _, cx| {
                        this.is_default = *is_default;
                        cx.notify();
                    })),
            )
            .child(field("Badge on the taskbar", self.render_marks(cx)))
            .when(matches!(self.mark, Mark::Color(_)), |form| {
                form.child(field(
                    "Letters on the badge (1 or 2, optional)",
                    div()
                        .w(px(80.))
                        .child(Input::new(&self.label).aria_label("Letters on the badge")),
                ))
            })
            .when(!self.apps.is_empty(), |form| {
                form.child(field("Apps", self.render_apps(cx)))
            })
    }
}
