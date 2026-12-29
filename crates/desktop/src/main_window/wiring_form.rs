//! The form that shows who answers each command and opens each link and file of a profile, and lets
//! the user choose.

use gpui_kit::component::button::Button;
use gpui_kit::component::checkbox::Checkbox;
use gpui_kit::component::menu::{DropdownMenu as _, PopupMenu, PopupMenuItem};
use gpui_kit::component::{ActiveTheme as _, Icon, IconName, Sizable as _, StyledExt as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::{
    Anchor, AnyElement, App, AppContext as _, Context, IntoElement, ParentElement as _, Render, SharedString,
    Styled as _, WeakEntity, Window, div,
};
use ppm::core::config::AppManifests;
use ppm::core::layout::PortableLayout;
use ppm::core::profiles::{Profile, ProfileId};
use ppm::core::registered::with_registered_links;
use ppm::core::wiring::{Binding, CommandName, Fallback, Offer, OpenTarget, Target, bindings};

use super::{MainWindow, Request, dialogs};

struct WiringForm {
    id: ProfileId,
    /// With the choices as they stand in the form.
    profile: Profile,
    /// Only what is installed: nothing else can answer.
    manifests: AppManifests,
}

/// What the menu of one command, link or file does.
#[derive(Clone)]
enum Choice {
    /// The application that offers it, or the preferred one of several.
    Automatic,
    /// The one named, whatever else is chosen.
    Always(String),
    /// The application goes first wherever several offer the same.
    Prefer(String),
}

impl MainWindow {
    pub(super) fn choose_who_answers(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let (Some(library), Some((id, profile))) = (self.library(), self.profile()) else {
            return;
        };
        let mut manifests = library.list.manifests.clone();
        manifests
            .apps
            .retain(|_, app| app.installed_arch_for(&self.root, self.host).is_some());
        let folder = PortableLayout::new(&self.root).profile(id.as_str());
        let manifests = match with_registered_links(manifests, &folder) {
            Ok(manifests) => manifests,
            Err(error) => {
                self.report(
                    "Commands and links cannot be shown",
                    format!("{error:#}"),
                    Request::ChooseWhoAnswers,
                );
                cx.notify();
                return;
            }
        };
        let form = WiringForm {
            id: id.clone(),
            profile: profile.clone(),
            manifests,
        };
        let title = format!("Commands and links in {}", profile.shown_name(id));
        let form = cx.new(|_| form);
        let main_window = cx.weak_entity();
        let save = {
            let form = form.clone();
            move |window: &mut Window, cx: &mut App| {
                let request = Request::SaveChoices {
                    id: form.read(cx).id.clone(),
                    choices: form.read(cx).profile.wiring.clone(),
                };
                // An error means the window has closed.
                main_window
                    .update(cx, |this, cx| this.request(request, window, cx))
                    .ok();
                true
            }
        };
        dialogs::open_form(title, form.into(), |_| None, save, window, cx);
    }
}

impl WiringForm {
    fn name(&self, target: Target<'_>) -> SharedString {
        match target {
            Target::Host => "This PC".into(),
            Target::Nobody => "Nobody".into(),
            Target::App(id) => match self.manifests.apps.get(id) {
                Some(app) => app.name.clone().into(),
                None => format!("{id} (not installed)").into(),
            },
        }
    }

    fn choose<T: Offer>(&mut self, offer: &T, choice: Choice, cx: &mut Context<'_, Self>) {
        let wiring = &mut self.profile.wiring;
        match choice {
            Choice::Automatic => wiring.choose(offer, None),
            Choice::Always(name) => wiring.choose(offer, Some(name)),
            Choice::Prefer(id) => {
                // The choice for this one would hide that the application is preferred.
                wiring.choose(offer, None);
                wiring.prefer.retain(|preferred| *preferred != id);
                wiring.prefer.insert(0, id);
            }
        }
        cx.notify();
    }

    fn render_offers<T: Offer>(&self, title: &'static str, cx: &Context<'_, Self>) -> Option<AnyElement> {
        let rows: Vec<AnyElement> = bindings::<T>(&self.profile, &self.manifests, |_| true)
            .into_iter()
            .map(|(offer, binding)| self.render_offer(offer, &binding, cx))
            .collect();
        (!rows.is_empty()).then(|| {
            v_flex()
                .gap_1()
                .child(div().font_semibold().child(title))
                .children(rows)
                .into_any_element()
        })
    }

    fn render_offer<T: Offer>(&self, offer: &T, binding: &Binding<'_>, cx: &Context<'_, Self>) -> AnyElement {
        let name = SharedString::from(offer.as_str().to_string());
        let answer = self.name(binding.target);
        let menu = self.menu(offer, binding);
        let (form, offer) = (cx.weak_entity(), offer.clone());
        h_flex()
            .justify_between()
            .gap_2()
            .child(
                v_flex()
                    .min_w_0()
                    .child(div().truncate().child(name.clone()))
                    .when(!binding.undecided().is_empty(), |row| {
                        row.child(
                            h_flex()
                                .gap_1()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    Icon::new(IconName::TriangleAlert)
                                        .xsmall()
                                        .text_color(cx.theme().warning),
                                )
                                .child("Several apps offer this"),
                        )
                    }),
            )
            .child(
                Button::new(SharedString::from(format!("answer-{name}")))
                    .outline()
                    .small()
                    .label(answer.clone())
                    .accessibility_label(format!("{name}: {answer}"))
                    .dropdown_caret(true)
                    .dropdown_menu_with_anchor(Anchor::TopRight, move |popup, _, _| {
                        menu.iter()
                            .fold(popup, |popup, entry| entry.add_to(popup, &form, &offer))
                    }),
            )
            .into_any_element()
    }

    fn menu<T: Offer>(&self, offer: &T, binding: &Binding<'_>) -> Vec<MenuEntry> {
        let chosen = self.profile.wiring.choice(offer);
        let is_first = |id: &str| {
            self.profile
                .wiring
                .prefer
                .first()
                .is_some_and(|first| first == id)
        };
        let always = binding
            .offering
            .iter()
            .map(|id| Target::App(id))
            .chain([Target::Host, Target::Nobody])
            .map(|target| MenuEntry {
                label: self.name(target),
                is_checked: chosen == Some(target),
                starts_group: false,
                choice: Choice::Always(target.name().to_string()),
            });
        let prefer = binding
            .offering
            .iter()
            .filter(|id| binding.offering.len() > 1 && !is_first(id))
            .enumerate()
            .map(|(position, id)| MenuEntry {
                label: format!("Prefer {} for everything", self.name(Target::App(id))).into(),
                is_checked: false,
                starts_group: position == 0,
                choice: Choice::Prefer((*id).to_string()),
            });
        // Without an application that offers it there is nothing to go by, and the entry goes.
        let automatic = MenuEntry {
            label: match binding.offering.is_empty() {
                true => "No choice".into(),
                false => "Automatic".into(),
            },
            is_checked: chosen.is_none(),
            starts_group: false,
            choice: Choice::Automatic,
        };
        std::iter::once(automatic).chain(always).chain(prefer).collect()
    }

    fn render_preferred(&self, cx: &mut Context<'_, Self>) -> Option<AnyElement> {
        let preferred: Vec<AnyElement> = self
            .profile
            .wiring
            .prefer
            .iter()
            .map(|id| {
                let name = self.name(Target::named(id));
                let id = id.clone();
                Button::new(SharedString::from(format!("prefer-{id}")))
                    .outline()
                    .small()
                    .icon(IconName::Close)
                    .label(name.clone())
                    .accessibility_label(format!("Stop preferring {name}"))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.profile.wiring.prefer.retain(|preferred| *preferred != id);
                        cx.notify();
                    }))
                    .into_any_element()
            })
            .collect();
        (!preferred.is_empty()).then(|| {
            v_flex()
                .gap_1()
                .child(div().font_semibold().child("Preferred, the first one most"))
                .child(h_flex().flex_wrap().gap_1().children(preferred))
                .into_any_element()
        })
    }
}

struct MenuEntry {
    label: SharedString,
    is_checked: bool,
    starts_group: bool,
    choice: Choice,
}

impl MenuEntry {
    fn add_to<T: Offer>(&self, popup: PopupMenu, form: &WeakEntity<WiringForm>, offer: &T) -> PopupMenu {
        let (form, offer, choice) = (form.clone(), offer.clone(), self.choice.clone());
        let item = PopupMenuItem::new(self.label.clone())
            .checked(self.is_checked)
            .on_click(move |_, _, cx| {
                // An error means the form has closed.
                form.update(cx, |form, cx| form.choose(&offer, choice.clone(), cx))
                    .ok();
            });
        match self.starts_group {
            true => popup.separator().item(item),
            false => popup.item(item),
        }
    }
}

impl Render for WiringForm {
    fn render(&mut self, _: &mut Window, cx: &mut Context<'_, Self>) -> impl IntoElement {
        let commands = self.render_offers::<CommandName>("Commands", cx);
        let opens = self.render_offers::<OpenTarget>("Links and files", cx);
        let has_offers = commands.is_some() || opens.is_some();
        let muted = cx.theme().muted_foreground;
        v_flex()
            .gap_4()
            .text_sm()
            .child(div().text_color(muted).child(match has_offers {
                true => "Who answers when an app of this profile asks. A change counts from the next app you open.",
                false => "The apps of this profile offer no commands, and open no links or files for each other.",
            }))
            .children(self.render_preferred(cx))
            .children(commands)
            .children(opens)
            .child(
                Checkbox::new("fallback-host")
                    .label("Let this PC answer what no app offers")
                    .checked(self.profile.wiring.fallback == Fallback::Host)
                    .on_change(cx.listener(|this, is_host: &bool, _, cx| {
                        this.profile.wiring.fallback = match is_host {
                            true => Fallback::Host,
                            false => Fallback::None,
                        };
                        cx.notify();
                    })),
            )
    }
}
