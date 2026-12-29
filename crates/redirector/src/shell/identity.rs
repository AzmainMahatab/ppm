use crate::detour::{ReenterGuard, hook_export, load_trampoline};
use crate::locks::LazyLock;
use crate::paths::init_paths;
use crate::winstr::wide_to_string;
use portable_profile::Namespace;
use std::cell::Cell;
use std::ffi::c_void;
use std::sync::atomic::AtomicPtr;
use windows_sys::core::HRESULT;

thread_local! {
    static IN_APP_ID_HOOK: Cell<bool> = const { Cell::new(false) };
}

type FnSetCurrentProcessExplicitAppUserModelID = unsafe extern "system" fn(*const u16) -> HRESULT;
static REAL_SET_APP_USER_MODEL_ID: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static NAMESPACE: LazyLock<Namespace> = LazyLock::new(own_namespace);

/// The namespace of this process's root and profile.
///
/// # Why
/// Microsoft requires the same AppUserModelID across all windows and processes of one application.
/// An identity outside the namespace would share a taskbar group, pin or notification channel with
/// the same application in another profile, or with the one installed on the PC.
fn own_namespace() -> Namespace {
    let paths = init_paths();
    Namespace::new(&paths.root, &paths.profile_id().to_string_lossy())
}

fn sanitize_identity(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Builds the isolated AUMID of `identity` in this process's root and profile.
fn synthetic_aumid(identity: &str) -> String {
    format_aumid(NAMESPACE.as_str(), identity)
}

// Intention: Bound the identity segment of the AUMID.
// Why: Microsoft documents 128 characters as the maximum AppUserModelID length. The namespace
//      and its dot take 47 of those, so this bound keeps the result far inside the limit. The namespace is
//      never truncated - it alone carries the isolation boundary.
const MAX_IDENTITY_CHARS: usize = 34;

/// The generic identity used when an application supplies nothing usable.
///
/// # Why a fallback is required
/// An empty identity segment yields a bare namespace, a trailing-dot string that is not a
/// well-formed AppUserModelID.
const FALLBACK_IDENTITY: &str = "App";

/// Truncates `identity` to the segment budget.
///
/// # Why by characters instead of `String::truncate`
/// `String::truncate` panics when the byte index is not a character boundary, and these hooks
/// run in a library built with `panic = "abort"`: an application whose name contains any
/// multi-byte character - CJK, Cyrillic, an emoji - straddling byte 34 would have aborted the
/// host process. Counting characters cannot land mid-character.
fn truncate_identity(identity: &str) -> String {
    identity.chars().take(MAX_IDENTITY_CHARS).collect()
}

/// Strips a namespace this engine already applied, so re-parenting is idempotent.
///
/// # Why
/// An application that reads its own AUMID back and sets it again would otherwise be wrapped
/// twice, and the truncation would then cut the real identity out of the middle of its own name.
fn strip_existing_namespace<'a>(identity: &'a str, namespace: &str) -> &'a str {
    identity
        .strip_prefix(namespace)
        .and_then(|rest| rest.strip_prefix('.'))
        .unwrap_or(identity)
}

/// Builds the isolated AUMID of `identity` in `namespace`.
fn format_aumid(namespace: &str, identity: &str) -> String {
    let sanitized = sanitize_identity(strip_existing_namespace(identity, namespace));
    let truncated = truncate_identity(&sanitized);
    let segment = match truncated.is_empty() {
        true => FALLBACK_IDENTITY,
        false => &truncated,
    };
    format!("{namespace}.{segment}")
}

/// Proactively establishes the isolated identity during DLL attach, before any window can
/// exist. Reactive-only interception would leave the majority of applications - which never
/// call SetCurrentProcessExplicitAppUserModelID - grouped under their host-derived implicit
/// identity, out of sync with the isolated profile (the documented first-commit behavior,
/// evolved to dynamic derivation per root and profile).
/// # Safety
/// `shell32` must be a live module handle exposing `SetCurrentProcessExplicitAppUserModelID`.
pub(crate) unsafe fn init_app_user_model_id(shell32: windows_sys::Win32::Foundation::HMODULE) {
    // Identity precedence: runner-injected app name -> executable stem -> generic fallback.
    let raw_name = std::env::var("PPM_APP_NAME").unwrap_or_else(|_| {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().to_string()))
            .unwrap_or_else(|| "App".to_string())
    });
    let synthetic_id = synthetic_aumid(&raw_name);
    let app_id_wide = crate::winstr::to_wide(&synthetic_id);

    unsafe {
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

        if let Some(target) = GetProcAddress(
            shell32,
            c"SetCurrentProcessExplicitAppUserModelID".as_ptr().cast(),
        ) {
            let set_aumid: FnSetCurrentProcessExplicitAppUserModelID = std::mem::transmute(target);
            // SAFETY: `app_id_wide` is a NUL-terminated UTF-16 buffer outliving the call;
            // SetCurrentProcessExplicitAppUserModelID only reads it and records the identity
            // for this process.
            let res = set_aumid(app_id_wide.as_ptr());
            tracing::info!(
                "SetCurrentProcessExplicitAppUserModelID dynamically set to '{synthetic_id}', status: 0x{res:08X}"
            );
        }
    }
}

unsafe extern "system" fn hook_set_app_user_model_id(app_id: *const u16) -> HRESULT {
    let real_fn: FnSetCurrentProcessExplicitAppUserModelID =
        unsafe { std::mem::transmute(load_trampoline(&REAL_SET_APP_USER_MODEL_ID)) };

    // SAFETY: forwarding to the original API is the documented fallback for re-entrant
    // calls; `load_trampoline` guarantees the trampoline is published and call-valid.
    let Some(_guard) = ReenterGuard::enter(&IN_APP_ID_HOOK) else {
        return unsafe { real_fn(app_id) };
    };

    // Keep app-initiated identity requests inside the same namespace as the
    // proactive AUMID set during attach: Microsoft requires one AppUserModelID across all
    // windows and processes of an application, so an app-provided ID is re-parented under the
    // portable root instead of colliding with the host-installed original.
    let app_id_str = wide_to_string(app_id);
    let synthetic_id = synthetic_aumid(&app_id_str);
    let synthetic_wide = crate::winstr::to_wide(&synthetic_id);

    tracing::debug!("SetCurrentProcessExplicitAppUserModelID: mapped '{app_id_str}' -> '{synthetic_id}'");

    // SAFETY: forwarding the rewritten AppID to the original API.
    unsafe { real_fn(synthetic_wide.as_ptr()) }
}

/// Wires the identity layer: proactive AUMID establishment first (before any window
/// can exist), then the interception guard so app-initiated identity changes stay in sync
/// with the isolated namespace instead of clobbering it.
pub fn init_hooks() {
    unsafe {
        let shell32 = crate::host_modules::loaded(windows_sys::core::w!("shell32.dll"));
        if shell32.is_null() {
            tracing::error!(
                "shell32.dll is not loaded although it is a static import; process identity hooks skipped"
            );
            return;
        }
        init_app_user_model_id(shell32);
        hook_export(
            shell32,
            "SetCurrentProcessExplicitAppUserModelID",
            &REAL_SET_APP_USER_MODEL_ID,
            hook_set_app_user_model_id as *mut c_void,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_keeps_namespace_characters_and_masks_the_rest() {
        assert_eq!(sanitize_identity("Some.App_v2-beta"), "Some.App_v2-beta");
        assert_eq!(sanitize_identity("My App (1)!"), "My_App__1__");
        assert_eq!(sanitize_identity(""), "");
    }

    #[test]
    fn aumid_keeps_its_namespace_and_truncates_long_identities() {
        let own = "PPM.Portable.0123456789abcdef.fedcba9876543210";
        assert_eq!(
            format_aumid(own, "Some.App"),
            "PPM.Portable.0123456789abcdef.fedcba9876543210.Some.App"
        );

        let long_identity = "a".repeat(40);
        let aumid = format_aumid(own, &long_identity);
        assert_eq!(aumid, format!("{own}.{}", "a".repeat(MAX_IDENTITY_CHARS)));
    }

    /// Regression: truncation used `String::truncate`, which panics on a non-character-boundary
    /// byte index. In a `panic = "abort"` library that took the whole host process down.
    #[test]
    fn a_multibyte_identity_is_truncated_without_panicking() {
        let own = "PPM.Portable.0123456789abcdef.fedcba9876543210";

        // Each of these is multi-byte in UTF-8, so a byte-indexed truncation lands mid-character.
        for identity in [
            "日本語のアプリケーション名前".repeat(4),
            "Ж".repeat(60),
            "🙂".repeat(40),
        ] {
            let aumid = format_aumid(own, &identity);
            let segment = aumid
                .strip_prefix(own)
                .and_then(|rest| rest.strip_prefix('.'))
                .expect("the identity is in the namespace");
            assert!(segment.chars().count() <= MAX_IDENTITY_CHARS);
        }
    }

    /// Re-parenting must be idempotent: an application that reads its own AUMID back and sets it
    /// again used to be wrapped a second time, which truncation then cut apart.
    #[test]
    fn re_parenting_an_already_namespaced_identity_is_idempotent() {
        let own = "PPM.Portable.0123456789abcdef.fedcba9876543210";
        let once = format_aumid(own, "Some.App");
        let twice = format_aumid(own, &once);

        assert_eq!(once, twice);
        assert_eq!(twice, "PPM.Portable.0123456789abcdef.fedcba9876543210.Some.App");
    }

    #[test]
    fn an_unusable_identity_falls_back_instead_of_producing_a_trailing_dot() {
        let own = "PPM.Portable.0123456789abcdef.fedcba9876543210";

        for empty in ["", "!!!"] {
            let aumid = format_aumid(own, empty);
            assert!(
                !aumid.ends_with('.'),
                "an AUMID must never end with the namespace separator: {aumid}"
            );
        }
        assert_eq!(format_aumid(own, ""), format!("{own}.{FALLBACK_IDENTITY}"));
    }
}
