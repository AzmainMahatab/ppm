//! The window driven as a user drives it: by clicking what is on the screen.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::test::{TestAppContextExt as _, TestWindowExt as _};
use gpui_kit::{AnyWindowHandle, App, AppContext as _, TestAppContext, Window, WindowOptions};
use ppm::core::arch::CpuArch;
use ppm::core::layout::PortableLayout;

use super::MainWindow;

/// On the test's own clock, which stands still while files are read. Each 10 ms of it draw the
/// window once, so a failing wait takes a minute or so.
const PATIENCE: Duration = Duration::from_secs(5);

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
    engine["global_env"] = serde_json::json!({"ENGINE_DIR": "{root}"});
    let manifest = serde_json::json!({ "apps": {
        "alpha": app("Alpha"), "beta": app("Beta"), "engine": engine
    }});
    let path = PortableLayout::new(root.path()).deployed_manifest();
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
            cx.new(|cx| MainWindow::new(root, window, cx))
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
    // The catalog appears once the folder holds a manifest.
    cx.wait_for(window, PATIENCE, |window, _| {
        window.try_find("install-firefox").is_some()
    })
    .await;

    assert!(PortableLayout::new(root.path()).deployed_manifest().is_file());
}
