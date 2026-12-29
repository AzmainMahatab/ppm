//! The window's state and what the user can do with it. How it looks is in the submodules.

mod activity;
mod add_apps;
mod dialogs;
mod my_apps;
mod profile_form;
mod setup;
mod view;
mod wiring_form;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt as _;
use futures::channel::mpsc;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{Theme, WindowExt as _};
use gpui_kit::{
    App, AppContext as _, Context, Entity, FocusHandle, KeyBinding, ScrollHandle, SharedString, Subscription,
    Task, Window,
};
use ppm::core::arch::CpuArch;
use ppm::core::profiles::{Profile, ProfileId};
use ppm::core::wiring::Use;
use ppm::engine::profiles::ProfileEdit;
use ppm::engine::running::RunningApps;
use ppm::engine::{init, launcher, profiles};
use ppm::package::catalog::CatalogSource;
use ppm::package::install::InstallStage;

use crate::icons::IconCache;
use crate::jobs::{self, CancelFlag, Job, JobOutcome, Progress};
use crate::library::Library;
use crate::updates::{self, UpdateCheck};

gpui_kit::actions!(ppm, [FocusSearch, ShowMyApps, ShowAddApps]);

pub(crate) fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("ctrl-f", FocusSearch, None),
        KeyBinding::new("ctrl-1", ShowMyApps, None),
        KeyBinding::new("ctrl-2", ShowAddApps, None),
    ]);
}

// Why 2 s: soon enough for an application's mark to follow it opening and closing, and listing
//      the processes takes a few milliseconds.
const RUNNING_REFRESH: Duration = Duration::from_secs(2);

// Why 1 h: opening the page again and again asks once, and a window left open still shows a new
//      application the same day.
const CATALOG_IS_FRESH_FOR: Duration = Duration::from_secs(60 * 60);

pub(crate) struct MainWindow {
    root: Arc<Path>,
    catalog_source: Arc<CatalogSource>,
    catalog: Catalog,
    host: CpuArch,
    page: Page,
    library: LibraryState,
    /// The profile the user switched to. Until then it is the default one.
    chosen_profile: Option<ProfileId>,
    icons: IconCache,
    running: RunningApps,
    /// Applications being started: their first process does not exist yet.
    opening: BTreeSet<SharedString>,
    updates: Updates,
    active: Option<ActiveJob>,
    queue: VecDeque<Job>,
    problems: VecDeque<Problem>,
    is_setting_up: bool,
    /// The user closed the window during a job: it closes once that has stopped.
    is_closing: bool,
    /// Focused while nothing in the window is, so that the keyboard shortcuts always arrive.
    focus: FocusHandle,
    search: Entity<InputState>,
    my_apps_scroll: ScrollHandle,
    add_apps_scroll: ScrollHandle,
    reload: Task<()>,
    running_refresh: Task<()>,
    _running_timer: Task<()>,
    _subscriptions: Vec<Subscription>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    MyApps,
    AddApps,
}

impl Page {
    const ALL: [Self; 2] = [Self::MyApps, Self::AddApps];

    fn title(self) -> &'static str {
        match self {
            Self::MyApps => "My apps",
            Self::AddApps => "Add apps",
        }
    }
}

enum LibraryState {
    Reading,
    NotSetUp,
    Unreadable(SharedString),
    Ready(Library),
}

/// Whether the root's catalog is the current one.
enum Catalog {
    NotRefreshed,
    Refreshing,
    Refreshed(Instant),
    Unreachable(SharedString),
}

enum Updates {
    NotChecked,
    Checking,
    /// The newer version of each application that has one, by id.
    Checked(BTreeMap<SharedString, SharedString>),
}

struct ActiveJob {
    job: Job,
    cancel: CancelFlag,
    progress: Option<Progress>,
}

impl ActiveJob {
    /// An application is never left half unpacked, and everything without a download takes a moment.
    fn can_be_cancelled(&self) -> bool {
        let is_unpacking = self
            .progress
            .as_ref()
            .is_some_and(|progress| progress.stage == InstallStage::Unpacking);
        self.job.task.has_download() && !is_unpacking && !self.cancel.is_set()
    }
}

/// Something that did not work, kept until the user has seen it.
#[derive(Clone)]
struct Problem {
    title: SharedString,
    detail: SharedString,
    retry: Request,
}

/// Something the user asked for and may ask for again.
#[derive(Clone)]
enum Request {
    Open {
        app_id: SharedString,
        profile: Option<ProfileId>,
    },
    Run(Job),
    /// Changes the profile `id`, or creates one.
    SaveProfile {
        id: Option<ProfileId>,
        edit: ProfileEdit,
    },
    /// Sets who answers in the profile `id`.
    SaveChoices {
        id: ProfileId,
        choices: Use,
    },
    /// Shows who answers in the profile, to change it.
    ChooseWhoAnswers,
    CheckForUpdates,
    RefreshCatalog,
    SetUp,
}

impl MainWindow {
    pub(crate) fn new(
        root: Arc<Path>,
        catalog_source: CatalogSource,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) -> Self {
        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search"));
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let subscriptions = vec![
            // Ex: the page with the focused control was left.
            cx.on_focus_lost(window, |this, window, cx| this.focus.focus(window, cx)),
            cx.subscribe_in(&search, window, |this, _, event, _, cx| match event {
                InputEvent::Change => cx.notify(),
                InputEvent::PressEnter { .. } => this.open_only_match(cx),
                InputEvent::Focus | InputEvent::Blur => {}
            }),
            cx.observe_window_appearance(window, |_, window, cx| {
                Theme::sync_system_appearance(Some(window), cx);
            }),
            // The root may have changed meanwhile: `ppm.exe` works on the same one.
            cx.observe_window_activation(window, |this, window, cx| {
                if window.is_window_active() {
                    this.reload(window, cx);
                }
            }),
        ];
        let running_timer = cx.spawn_in(window, async move |this, cx| {
            loop {
                cx.background_executor().timer(RUNNING_REFRESH).await;
                let refreshed = this.update_in(cx, |this, window, cx| {
                    if window.is_window_active() {
                        this.refresh_running(cx);
                    }
                });
                if refreshed.is_err() {
                    break;
                }
            }
        });
        let this = cx.weak_entity();
        window.on_window_should_close(cx, move |window, cx| {
            this.update(cx, |this, cx| this.may_close(window, cx))
                .unwrap_or(true)
        });

        let mut this = Self {
            root,
            catalog_source: Arc::new(catalog_source),
            catalog: Catalog::NotRefreshed,
            host: CpuArch::current(),
            page: Page::MyApps,
            library: LibraryState::Reading,
            chosen_profile: None,
            icons: IconCache::default(),
            running: RunningApps::default(),
            opening: BTreeSet::new(),
            updates: Updates::NotChecked,
            active: None,
            queue: VecDeque::new(),
            problems: VecDeque::new(),
            is_setting_up: false,
            is_closing: false,
            focus,
            search,
            my_apps_scroll: ScrollHandle::new(),
            add_apps_scroll: ScrollHandle::new(),
            reload: Task::ready(()),
            running_refresh: Task::ready(()),
            _running_timer: running_timer,
            _subscriptions: subscriptions,
        };
        this.reload(window, cx);
        this
    }

    /// Reads the root again. What is shown stays until the answer is there.
    fn reload(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let icon_size = (my_apps::ICON_SIZE * window.scale_factor()).ceil() as u32;
        let (root, host, mut icons) = (self.root.clone(), self.host, self.icons.clone());
        self.reload = cx.spawn_in(window, async move |this, cx| {
            let (read, icons) = cx
                .background_spawn(async move {
                    let read = Library::read(&root, host, &mut icons, icon_size);
                    (read, icons)
                })
                .await;
            // An error here means the window has closed, as in every update below.
            this.update_in(cx, |this, window, cx| {
                this.icons = icons;
                this.library = match read {
                    Ok(Some(library)) => LibraryState::Ready(library),
                    Ok(None) => LibraryState::NotSetUp,
                    Err(error) => {
                        tracing::error!("The list of applications could not be read: {error:#}");
                        LibraryState::Unreadable(format!("{error:#}").into())
                    }
                };
                // Waiting jobs stand still while the list cannot be read.
                this.start_next_job(window, cx);
                this.refresh_running(cx);
                cx.notify();
            })
            .ok();
        });
    }

    fn refresh_running(&mut self, cx: &mut Context<'_, Self>) {
        let LibraryState::Ready(library) = &self.library else {
            return;
        };
        let (root, list) = (self.root.clone(), library.list.clone());
        self.running_refresh = cx.spawn(async move |this, cx| {
            let running = cx
                .background_spawn(async move { RunningApps::read(&root, &list.manifests) })
                .await;
            this.update(cx, |this, cx| match running {
                Ok(running) if running == this.running => {}
                Ok(running) => {
                    this.running = running;
                    cx.notify();
                }
                Err(error) => tracing::warn!("{error:#}"),
            })
            .ok();
        });
    }

    fn library(&self) -> Option<&Library> {
        match &self.library {
            LibraryState::Ready(library) => Some(library),
            LibraryState::Reading | LibraryState::NotSetUp | LibraryState::Unreadable(_) => None,
        }
    }

    /// Whether the application runs in any profile, so that Windows keeps its files locked.
    fn is_running(&self, id: &str) -> bool {
        self.running.is_running(id)
    }

    /// The profile the window shows and opens applications in. A root from before profiles has none.
    fn profile(&self) -> Option<(&ProfileId, &Profile)> {
        let profiles = self.library()?.profiles.as_ref()?;
        // The chosen one may be gone: the user can edit the file as well.
        let chosen = self
            .chosen_profile
            .as_ref()
            .and_then(|id| profiles.profiles.get_key_value(id));
        Some(chosen.unwrap_or_else(|| profiles.default_profile()))
    }

    fn profile_id(&self) -> Option<ProfileId> {
        self.profile().map(|(id, _)| id.clone())
    }

    fn switch_profile(&mut self, id: ProfileId, cx: &mut Context<'_, Self>) {
        self.chosen_profile = Some(id);
        // Another list, which starts at its top.
        self.my_apps_scroll = ScrollHandle::new();
        cx.notify();
    }

    /// Whether more than one profile uses the application.
    fn is_shared(&self, app_id: &str) -> bool {
        self.library()
            .and_then(|library| library.profiles.as_ref())
            .is_some_and(|profiles| profiles.users_of(app_id).count() > 1)
    }

    /// Whether the application runs in the profile shown.
    fn is_open(&self, app_id: &str) -> bool {
        self.profile()
            .is_some_and(|(id, _)| self.running.is_running_in(app_id, id.as_str()))
    }

    /// The version an installed application can be updated to.
    fn newer_version(&self, id: &SharedString) -> Option<&SharedString> {
        match &self.updates {
            Updates::Checked(available) => available.get(id),
            Updates::NotChecked | Updates::Checking => None,
        }
    }

    fn show_page(&mut self, page: Page, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.page = page;
        let is_fresh = match &self.catalog {
            Catalog::Refreshing => true,
            Catalog::Refreshed(at) => at.elapsed() < CATALOG_IS_FRESH_FOR,
            Catalog::NotRefreshed | Catalog::Unreachable(_) => false,
        };
        if page == Page::AddApps && !is_fresh {
            self.refresh_catalog(window, cx);
        }
        cx.notify();
    }

    /// Brings the list of apps up to date. Without a connection the one at hand stays.
    fn refresh_catalog(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.catalog = Catalog::Refreshing;
        cx.notify();
        let (root, source) = (self.root.clone(), self.catalog_source.clone());
        cx.spawn_in(window, async move |this, cx| {
            let refreshed = cx
                .background_spawn(async move { updates::refresh_catalog(&root, &source) })
                .await;
            this.update_in(cx, |this, window, cx| {
                this.catalog = match refreshed {
                    Ok(()) => Catalog::Refreshed(Instant::now()),
                    Err(error) => {
                        tracing::warn!("{error:#}");
                        // The page says what failed; the reason is all it needs. The log has the rest.
                        Catalog::Unreachable(error.root_cause().to_string().into())
                    }
                };
                this.reload(window, cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn query(&self, cx: &App) -> SharedString {
        self.search.read(cx).value()
    }

    fn request(&mut self, request: Request, window: &mut Window, cx: &mut Context<'_, Self>) {
        match request {
            Request::Open { app_id, profile } => self.open(&app_id, profile, cx),
            Request::Run(job) => self.enqueue(job, window, cx),
            Request::SaveProfile { id, edit } => {
                let title = format!("The profile {} was not saved", edit.name);
                let retry = Request::SaveProfile {
                    id: id.clone(),
                    edit: edit.clone(),
                };
                let save = move |root: &Path| profiles::save(root, id.as_ref(), &edit);
                self.change_profile(title, retry, save, window, cx);
            }
            Request::SaveChoices { id, choices } => {
                let retry = Request::SaveChoices {
                    id: id.clone(),
                    choices: choices.clone(),
                };
                let save = move |root: &Path| profiles::set_choices(root, &id, &choices).map(|()| id);
                self.change_profile("The choices were not saved", retry, save, window, cx);
            }
            Request::CheckForUpdates => self.check_for_updates(window, cx),
            Request::RefreshCatalog => self.refresh_catalog(window, cx),
            Request::ChooseWhoAnswers => self.choose_who_answers(window, cx),
            Request::SetUp => self.set_up(window, cx),
        }
    }

    fn report(&mut self, title: impl Into<SharedString>, detail: impl Into<SharedString>, retry: Request) {
        self.problems.push_back(Problem {
            title: title.into(),
            detail: detail.into(),
            retry,
        });
    }
}

/// Opening applications.
impl MainWindow {
    fn open(&mut self, id: &SharedString, profile: Option<ProfileId>, cx: &mut Context<'_, Self>) {
        let Some(library) = self.library() else {
            return;
        };
        let (root, list, id) = (self.root.clone(), library.list.clone(), id.clone());
        let Some(app) = list.manifests.apps.get(id.as_ref()).cloned() else {
            return;
        };
        if !self.opening.insert(id.clone()) {
            return;
        }
        cx.notify();
        cx.spawn(async move |this, cx| {
            let opened = cx
                .background_spawn({
                    let (id, app, profile) = (id.clone(), app.clone(), profile.clone());
                    async move { launcher::open(&root, profile.as_ref(), &id, &app) }
                })
                .await;
            this.update(cx, |this, cx| {
                this.opening.remove(&id);
                if let Err(error) = opened {
                    tracing::error!("'{id}' did not open: {error:#}");
                    this.report(
                        format!("{} did not open", app.name),
                        format!("{error:#}"),
                        Request::Open { app_id: id, profile },
                    );
                }
                this.refresh_running(cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Enter in the search field opens the application found, when there is no doubt which.
    fn open_only_match(&mut self, cx: &mut Context<'_, Self>) {
        let query = self.query(cx);
        if self.page != Page::MyApps || query.trim().is_empty() {
            return;
        }
        let Some(library) = self.library() else {
            return;
        };
        let mut matches = my_apps::shown(library, self.profile(), &query);
        if let (Some(app), None) = (matches.next(), matches.next()) {
            let id = app.id.clone();
            drop(matches);
            self.open(&id, self.profile_id(), cx);
        }
    }
}

/// Changing what is installed.
impl MainWindow {
    fn enqueue(&mut self, job: Job, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.job_of(&job.app_id).is_none() {
            self.queue.push_back(job);
            self.start_next_job(window, cx);
            cx.notify();
        }
    }

    /// The job working on an application or waiting to.
    fn job_of(&self, app_id: &str) -> Option<&Job> {
        self.active
            .iter()
            .map(|active| &active.job)
            .chain(&self.queue)
            .find(|job| job.app_id == app_id)
    }

    fn start_next_job(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if self.active.is_some() {
            return;
        }
        let Some(library) = self.library() else {
            return;
        };
        let (root, host, list) = (self.root.clone(), self.host, library.list.clone());
        let Some(job) = self.queue.pop_front() else {
            return;
        };
        let cancel = CancelFlag::default();
        let (reporter, mut reports) = mpsc::unbounded();
        self.active = Some(ActiveJob {
            job: job.clone(),
            cancel: cancel.clone(),
            progress: None,
        });
        cx.spawn_in(window, async move |this, cx| {
            let work = cx.background_spawn({
                let job = job.clone();
                async move { job.run(&root, &list, host, cancel, reporter) }
            });
            // The reports end when the job drops its end of the channel.
            while let Some(progress) = reports.next().await {
                this.update(cx, |this, cx| {
                    if let Some(active) = &mut this.active {
                        active.progress = Some(progress);
                        cx.notify();
                    }
                })
                .ok();
            }
            let outcome = work.await;
            this.update_in(cx, |this, window, cx| this.finish_job(job, outcome, window, cx))
                .ok();
        })
        .detach();
    }

    fn finish_job(&mut self, job: Job, outcome: JobOutcome, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.active = None;
        if self.is_closing {
            window.remove_window();
            return;
        }
        match outcome {
            JobOutcome::Done => {
                if let Updates::Checked(available) = &mut self.updates {
                    available.remove(&job.app_id);
                }
            }
            JobOutcome::Cancelled => {}
            JobOutcome::Failed(detail) => {
                let title = match job.task {
                    jobs::Task::Install => format!("{} was not installed", job.app_name),
                    jobs::Task::Add => format!("{} was not added", job.app_name),
                    jobs::Task::Remove => format!("{} was not removed", job.app_name),
                    jobs::Task::Update => format!("{} was not updated", job.app_name),
                    jobs::Task::Uninstall => format!("{} was not uninstalled", job.app_name),
                };
                self.report(title, detail, Request::Run(job));
            }
        }
        self.start_next_job(window, cx);
        self.reload(window, cx);
        cx.notify();
    }

    fn cancel_active(&mut self, cx: &mut Context<'_, Self>) {
        if let Some(active) = &self.active {
            active.cancel.cancel();
            cx.notify();
        }
    }

    fn withdraw(&mut self, app_id: &str, cx: &mut Context<'_, Self>) {
        self.queue.retain(|job| job.app_id != app_id);
        cx.notify();
    }

    fn check_for_updates(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let (root, host, source) = (self.root.clone(), self.host, self.catalog_source.clone());
        self.updates = Updates::Checking;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let check = cx
                .background_spawn(async move { updates::check(&root, &source, host) })
                .await;
            this.update_in(cx, |this, window, cx| {
                match check {
                    Ok(check) => this.take_updates(check),
                    Err(error) => {
                        this.updates = Updates::NotChecked;
                        this.report(
                            "Could not check for updates",
                            format!("{error:#}"),
                            Request::CheckForUpdates,
                        );
                    }
                }
                this.reload(window, cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn take_updates(&mut self, check: UpdateCheck) {
        if !check.failures.is_empty() {
            self.report(
                match check.failures.len() {
                    1 => "Could not check 1 app for updates".to_string(),
                    count => format!("Could not check {count} apps for updates"),
                },
                check.failures.join("\n\n"),
                Request::CheckForUpdates,
            );
        }
        self.updates = Updates::Checked(check.available);
    }

    /// Updates everything that has a newer version and is not in use.
    fn update_all(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        let (Updates::Checked(available), Some(library)) = (&self.updates, self.library()) else {
            return;
        };
        let (in_use, jobs): (Vec<Job>, Vec<Job>) = available
            .keys()
            .filter_map(|id| library.app(id))
            .map(|app| Job {
                app_id: app.id.clone(),
                app_name: app.name.clone(),
                task: jobs::Task::Update,
                profile: None,
            })
            .partition(|job| self.is_running(&job.app_id));
        for job in jobs {
            self.enqueue(job, window, cx);
        }
        if !in_use.is_empty() {
            let names: Vec<&str> = in_use.iter().map(|job| job.app_name.as_ref()).collect();
            dialogs::close_first(&names.join(", "), "update", window, cx);
        }
    }

    /// Whether the window may close now. During a job the user decides first.
    fn may_close(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) -> bool {
        let Some(active) = &self.active else {
            return true;
        };
        if !window.has_active_dialog(cx) {
            dialogs::confirm_closing(&active.job, cx.weak_entity(), window, cx);
        }
        false
    }

    /// Closes the window as soon as the job at work has stopped.
    fn close_after_job(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        self.queue.clear();
        match &self.active {
            Some(active) => {
                active.cancel.cancel();
                self.is_closing = true;
                cx.notify();
            }
            None => window.remove_window(),
        }
    }
}

/// Changing the profiles.
impl MainWindow {
    /// Does `save` in the background and shows the profile it returns.
    fn change_profile(
        &mut self,
        failure_title: impl Into<SharedString>,
        retry: Request,
        save: impl FnOnce(&Path) -> anyhow::Result<ProfileId> + Send + 'static,
        window: &mut Window,
        cx: &mut Context<'_, Self>,
    ) {
        let Some(library) = self.library() else {
            return;
        };
        let (root, list) = (self.root.clone(), library.list.clone());
        let failure_title = failure_title.into();
        cx.spawn_in(window, async move |this, cx| {
            let saved = cx
                .background_spawn(async move {
                    let saved = save(&root)?;
                    // Another default changes the names of the launchers.
                    launcher::generate_launchers(&root, &list.manifests)?;
                    anyhow::Ok(saved)
                })
                .await;
            this.update_in(cx, |this, window, cx| {
                match saved {
                    Ok(saved) => this.switch_profile(saved, cx),
                    Err(error) => {
                        tracing::error!("{failure_title}: {error:#}");
                        this.report(failure_title, format!("{error:#}"), retry);
                    }
                }
                this.reload(window, cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

/// The first start.
impl MainWindow {
    fn set_up(&mut self, window: &mut Window, cx: &mut Context<'_, Self>) {
        if std::mem::replace(&mut self.is_setting_up, true) {
            return;
        }
        cx.notify();
        let root = self.root.clone();
        cx.spawn_in(window, async move |this, cx| {
            let done = cx
                .background_spawn(async move { init::init_environment(&root) })
                .await;
            this.update_in(cx, |this, window, cx| {
                this.is_setting_up = false;
                match done {
                    Ok(()) => this.show_page(Page::AddApps, window, cx),
                    Err(error) => {
                        tracing::error!("Setting up failed: {error:#}");
                        this.report(
                            "This folder could not be set up",
                            format!("{error:#}"),
                            Request::SetUp,
                        );
                    }
                }
                this.reload(window, cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

#[cfg(test)]
mod tests;
