//! The window driven as a user drives it: by clicking what is on the screen.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::test::{TestAppContextExt as _, TestWindowExt as _};
use gpui_kit::{AnyWindowHandle, App, AppContext as _, TestAppContext, Window, WindowOptions};
use ppm::core::app_list::HeldCatalog;
use ppm::core::arch::CpuArch;
use ppm::core::layout::PortableLayout;
use ppm::package::catalog::CatalogSource;

use super::MainWindow;

/// On the test's own clock, which stands still while files are read. Each 10 ms of it draw the
/// window once, so a failing wait takes a minute or so.
const PATIENCE: Duration = Duration::from_secs(5);

/// Nothing listens on the discard port of this computer, so a download fails at once.
fn unreachable_catalog() -> CatalogSource {
    CatalogSource::new("https://127.0.0.1:9/catalog-v1.json", Vec::new())
}

/// A root whose manifest offers two applications and an engine, with `installed` in place.
fn portable_root(installed: &[&str]) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("temp root");
    let app = |name: &str| {
        serde_json::json!({
            "name": name, "target_dir": name, "executable": "app.exe",
            "version_check": {"type": "github_release", "repo": "o/r"}, "package": {"type": "zip"}
        })
    };
    let mut engine = app("Engine");
    engine.as_object_mut().expect("entry").remove("executable");
    let manifest = serde_json::json!({ "apps": {
        "alpha": app("Alpha"), "beta": app("Beta"), "engine": engine
    }});
    let path = PortableLayout::new(root.path()).own_apps();
    std::fs::create_dir_all(path.parent().expect("parent")).expect(".ppm");
    std::fs::write(&path, manifest.to_string()).expect("manifest");
    for name in installed {
        let dir = root
            .path()
            .join("Apps")
            .join(CpuArch::current().as_str())
            .join(name);
        std::fs::create_dir_all(&dir).expect("app dir");
        std::fs::write(dir.join("app.exe"), b"not a program").expect("executable");
    }
    root
}

async fn open_window(cx: &mut TestAppContext, root: &Path) -> AnyWindowHandle {
    // The window works with real files and threads, which the test's own clock does not advance.
    cx.executor().allow_parking();
    let root: Arc<Path> = root.into();
    let opened = cx.update(|cx| {
        gpui_kit::init(cx);
        crate::theme::init(cx);
        super::bind_keys(cx);
        gpui_kit::open_window(WindowOptions::default(), cx, move |window, cx| {
            cx.new(|cx| MainWindow::new(root, unreachable_catalog(), window, cx))
        })
    });
    let (window, _) = opened.await.expect("the window opens");
    window
}

/// Does one thing a user would and lets the window react to it before the next.
fn act(cx: &mut TestAppContext, window: AnyWindowHandle, action: impl FnOnce(&mut Window, &mut App)) {
    window
        .update(cx, |_, window, cx| {
            window.render_frame(cx);
            action(window, cx);
        })
        .expect("the window is open");
    cx.run_until_parked();
}

#[gpui_kit::test]
async fn an_installed_application_is_uninstalled_after_asking(cx: &mut TestAppContext) {
    let root = portable_root(&["Alpha", "Beta"]);
    let alpha = root
        .path()
        .join("Apps")
        .join(CpuArch::current().as_str())
        .join("Alpha");
    let window = open_window(cx, root.path()).await;
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("open-alpha").is_some()
    })
    .await;

    act(cx, window, |window, cx| window.click("menu-alpha", cx));
    // Uninstall is the menu's last command, and choosing it opens the question.
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("enter", cx));
    cx.wait_for(window, PATIENCE, |window, _| window.try_find("dialog").is_some())
        .await;
    assert!(alpha.exists(), "nothing is removed before the answer");

    act(cx, window, |window, cx| window.within("dialog").click("ok", cx));
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("open-alpha").is_none() && window.try_find("open-beta").is_some()
    })
    .await;
    assert!(!alpha.exists(), "the application is gone");
}

#[gpui_kit::test]
async fn only_what_is_missing_can_be_installed(cx: &mut TestAppContext) {
    let root = portable_root(&["Alpha"]);
    let window = open_window(cx, root.path()).await;
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("open-alpha").is_some()
    })
    .await;

    window
        .update(cx, |_, window, cx| {
            assert!(window.try_find("open-beta").is_none(), "Beta is not installed");
            window.press("ctrl-2", cx);
            window.render_frame(cx);
            assert!(window.try_find("install-beta").is_some());
            assert!(window.try_find("install-alpha").is_none(), "Alpha is installed");
            assert!(window.try_find("install-engine").is_none(), "engines come along");
        })
        .expect("window");
}

#[gpui_kit::test]
async fn an_empty_folder_is_set_up_from_the_window(cx: &mut TestAppContext) {
    let root = tempfile::tempdir().expect("temp root");
    let window = open_window(cx, root.path()).await;
    cx.wait_for(window, PATIENCE, |window, _| window.try_find("set-up").is_some())
        .await;

    window
        .update(cx, |_, window, cx| window.click("set-up", cx))
        .expect("window");
    // Set up without a connection: the page says what is missing and offers to try again.
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("refresh-catalog").is_some()
    })
    .await;

    assert!(PortableLayout::new(root.path()).own_apps().is_file());
}

#[gpui_kit::test]
async fn an_application_for_a_newer_ppm_is_shown_without_a_way_to_install_it(cx: &mut TestAppContext) {
    let root = portable_root(&[]);
    let catalog: HeldCatalog = serde_json::from_value(serde_json::json!({
        "published": 1, "kept": {},
        "apps": {"future": {"name": "Future", "requires_ppm": "999.0.0"}}
    }))
    .expect("catalog");
    catalog.write(root.path()).expect("catalog file");
    let window = open_window(cx, root.path()).await;
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("go-to-add-apps").is_some()
    })
    .await;

    act(cx, window, |window, cx| window.click("go-to-add-apps", cx));
    window
        .update(cx, |_, window, cx| {
            window.render_frame(cx);
            assert!(window.try_find("install-alpha").is_some());
            assert!(window.try_find("app-future").is_some(), "it is listed");
            assert!(window.try_find("install-future").is_none());
        })
        .expect("window");
}

#[gpui_kit::test]
async fn each_profile_shows_its_own_applications(cx: &mut TestAppContext) {
    let root = portable_root(&["Alpha", "Beta"]);
    let file = PortableLayout::new(root.path()).profiles();
    let profiles = serde_json::json!({ "default": "home", "profiles": {
        "home": {"apps": ["alpha", "beta"]}, "work": {"name": "At work", "apps": ["alpha"]}
    }});
    std::fs::write(&file, profiles.to_string()).expect("profiles");
    let apps_of = |id: &str| {
        let read = std::fs::read_to_string(&file).expect("profiles");
        let read: serde_json::Value = serde_json::from_str(&read).expect("JSON");
        read["profiles"][id]["apps"].clone()
    };
    let window = open_window(cx, root.path()).await;
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("open-beta").is_some()
    })
    .await;

    act(cx, window, |window, cx| window.click("profile", cx));
    // The second profile stands before the three commands.
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("enter", cx));
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("open-beta").is_none() && window.try_find("open-alpha").is_some()
    })
    .await;

    // Installed for the other profile, Beta needs no download here.
    act(cx, window, |window, cx| window.press("ctrl-2", cx));
    act(cx, window, |window, cx| window.click("add-beta", cx));
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("add-beta").is_none()
    })
    .await;
    assert_eq!(apps_of("work"), serde_json::json!(["alpha", "beta"]));
    assert!(root.path().join("beta@work.bat").is_file());

    // Before the last command of the menu, Uninstall.
    act(cx, window, |window, cx| window.press("ctrl-1", cx));
    act(cx, window, |window, cx| window.click("menu-alpha", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("enter", cx));
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("open-alpha").is_none()
    })
    .await;
    assert_eq!(apps_of("work"), serde_json::json!(["beta"]));
    assert_eq!(apps_of("home"), serde_json::json!(["alpha", "beta"]));
    assert!(root.path().join("alpha.bat").is_file(), "it stays installed");
}

#[gpui_kit::test]
async fn a_profile_is_created_from_the_window_and_becomes_the_default(cx: &mut TestAppContext) {
    let root = portable_root(&["Alpha", "Beta"]);
    let file = PortableLayout::new(root.path()).profiles();
    let profiles = serde_json::json!({ "profiles": {"default": {"apps": ["alpha", "beta"]}}});
    std::fs::write(&file, profiles.to_string()).expect("profiles");
    let window = open_window(cx, root.path()).await;
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("open-beta").is_some()
    })
    .await;

    act(cx, window, |window, cx| window.click("profile", cx));
    // The last command of the menu.
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("enter", cx));
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("save-form").is_some()
    })
    .await;

    // Without a name it is not saved, and the form stays.
    act(cx, window, |window, cx| window.click("save-form", cx));
    act(cx, window, |window, cx| {
        assert!(window.try_find("save-form").is_some());
        window.input("At work", cx);
    });
    act(cx, window, |window, cx| window.click("Teal", cx));
    act(cx, window, |window, cx| window.click("use-beta", cx));
    act(cx, window, |window, cx| window.click("default-profile", cx));
    act(cx, window, |window, cx| window.click("save-form", cx));
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("open-alpha").is_none() && window.try_find("open-beta").is_some()
    })
    .await;

    let read = std::fs::read_to_string(&file).expect("profiles");
    let read: serde_json::Value = serde_json::from_str(&read).expect("JSON");
    assert_eq!(
        read,
        serde_json::json!({ "default": "at-work", "profiles": {
            "at-work": {"name": "At work", "badge": {"color": "#0d9488"}, "apps": ["beta"]},
            "default": {"apps": ["alpha", "beta"]}
        }})
    );
    assert!(
        root.path().join("beta@default.bat").is_file(),
        "the launchers follow the default"
    );
}

#[gpui_kit::test]
async fn the_user_chooses_who_answers_a_command_that_two_applications_offer(cx: &mut TestAppContext) {
    let root = portable_root(&["Alpha", "Beta"]);
    let layout = PortableLayout::new(root.path());
    let read = |path: &Path| -> serde_json::Value {
        let text = std::fs::read_to_string(path).expect("file");
        serde_json::from_str(&text).expect("JSON")
    };
    let mut entries = read(&layout.own_apps());
    for app in ["alpha", "beta"] {
        entries["apps"][app]["provides"] =
            serde_json::json!({"commands": {"tool": "app.exe"}, "opens": [".pdf"]});
    }
    std::fs::write(layout.own_apps(), entries.to_string()).expect("entries");
    let profiles = serde_json::json!({ "profiles": {"default": {"apps": ["alpha", "beta"]}}});
    std::fs::write(layout.profiles(), profiles.to_string()).expect("profiles");
    // Beta registered a link of its own when it ran, under another drive letter.
    let registered = [
        (r"HKCU\Software\Classes\beta-link", "URL Protocol", ""),
        (
            r"HKCU\Software\Classes\beta-link\shell\open\command",
            "",
            r#""Q:\Apps\x64\Beta\app.exe" "%1""#,
        ),
    ]
    .map(|(key, name, value)| {
        let data: String = value
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let record =
            serde_json::json!({"op": "set_value", "key": key, "name": name, "val_type": 1, "data_hex": data});
        format!("{record}\n")
    });
    let journal = layout.profile("default").registry_journal();
    std::fs::create_dir_all(journal.parent().expect("a folder")).expect("folder");
    std::fs::write(journal, registered.concat()).expect("registry");
    let window = open_window(cx, root.path()).await;
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("open-beta").is_some()
    })
    .await;

    // Before the last command of the menu, New profile.
    act(cx, window, |window, cx| window.click("profile", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("enter", cx));
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("answer-tool").is_some() && window.try_find("answer-beta-link").is_some()
    })
    .await;
    // The last entry of the menu: Beta is preferred wherever both offer something.
    act(cx, window, |window, cx| window.click("answer-tool", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("enter", cx));
    // Automatic, Alpha, Beta, this PC, nobody; then to prefer Alpha.
    act(cx, window, |window, cx| window.click("answer-.pdf", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("up", cx));
    act(cx, window, |window, cx| window.press("enter", cx));
    act(cx, window, |window, cx| window.click("save-form", cx));
    cx.wait_for(window, PATIENCE, |_, _| {
        read(&layout.profiles())["profiles"]["default"]
            .get("use")
            .is_some()
    })
    .await;

    assert_eq!(
        read(&layout.profiles())["profiles"]["default"]["use"],
        serde_json::json!({"prefer": ["beta"], "opens": {".pdf": "none"}})
    );
}
