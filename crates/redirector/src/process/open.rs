//! Has the links and files an application opens answered by the applications of its profile.
//!
//! # Why the call and not the registry
//! For a link or file type the PC's user has chosen a program for, Windows accepts another choice only
//! with a hash it does not document. So the call itself is pointed to the program `ppm` prepared, which
//! starts the application with its own variables. See ADR-018.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicPtr;

use command_shim::{Handler, OPEN_TABLE_FILE, OpenTable};
use portable_profile::ProfileFolder;
use windows_sys::Win32::Foundation::{ERROR_NO_ASSOCIATION, ERROR_SUCCESS, S_FALSE, S_OK};
use windows_sys::Win32::Storage::Packaging::Appx::{GetPackagePathByFullName, GetPackagesByPackageFamily};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
use windows_sys::Win32::UI::Shell::{
    ASSOCF, ASSOCF_IS_PROTOCOL, ASSOCF_NONE, ASSOCSTR, ASSOCSTR_APPID, ASSOCSTR_COMMAND, ASSOCSTR_EXECUTABLE,
    AssocQueryStringW, PathCreateFromUrlW,
};
use windows_sys::core::{HRESULT, PCWSTR, PWSTR, w};

use crate::detour::{hook_export, load_trampoline};
use crate::paths::init_paths;
use crate::winstr::{to_wide, wide_to_string};

type FnAssocQueryStringW =
    unsafe extern "system" fn(ASSOCF, ASSOCSTR, PCWSTR, PCWSTR, PWSTR, *mut u32) -> HRESULT;

static REAL_ASSOC_QUERY_STRING_W: AtomicPtr<std::ffi::c_void> = AtomicPtr::new(std::ptr::null_mut());

/// The longest path Windows knows, with its terminator.
const LONGEST_PATH: usize = 32_768;

/// What becomes of a request to open something.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Opening {
    /// Windows answers it.
    AsAsked,
    /// This program is started instead.
    Start(Start),
    /// Nothing may open it.
    Refused,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Start {
    pub program: String,
    pub parameters: String,
}

/// Decides about opening `file`, a link or a path relative to `directory`, with the shell's `verb`.
pub(super) fn decide(verb: &str, file: &str, directory: &str) -> Opening {
    if !is_open(verb) {
        return Opening::AsAsked;
    }
    let Some(document) = Document::named(file, directory) else {
        return Opening::AsAsked;
    };
    let table = match read_table() {
        Ok(table) => table,
        Err(error) => {
            tracing::error!("'{file}' was not opened: what the profile opens cannot be read: {error}");
            return Opening::Refused;
        }
    };
    match table.targets.get(&document.target) {
        Some(Handler::Start { program, arguments }) => Opening::Start(Start {
            program: program.to_string_lossy().into_owned(),
            parameters: format!("{arguments} {}", quoted(&document.name))
                .trim_start()
                .to_string(),
        }),
        Some(Handler::Host) => Opening::AsAsked,
        Some(Handler::Refuse(reason)) => {
            tracing::warn!("'{file}' was not opened: '{}' {reason}", document.target);
            Opening::Refused
        }
        None if table.is_strict && is_opened_by_the_pc(&document.target) => {
            tracing::warn!(
                "'{file}' was not opened: no application of the profile opens '{}', and the profile \
                 uses no programs of the PC",
                document.target
            );
            Opening::Refused
        }
        None => Opening::AsAsked,
    }
}

fn is_open(verb: &str) -> bool {
    verb.is_empty() || verb.eq_ignore_ascii_case("open")
}

/// Read each time, because the profile may change while the application runs.
fn read_table() -> io::Result<OpenTable> {
    let folder = ProfileFolder::new(init_paths().profile_dir.clone()).openers();
    let content = std::fs::read(folder.join(OPEN_TABLE_FILE))?;
    serde_json::from_slice(&content).map_err(io::Error::from)
}

/// Something to open.
#[derive(Debug, PartialEq, Eq)]
struct Document {
    /// The scheme of a link, or the extension of a file with its dot, in lower case.
    target: String,
    /// The link, or the full path of the file.
    name: String,
}

impl Document {
    /// `None` for what no application is chosen for: folders, programs without an extension, and
    /// files that do not exist, which Windows reports to the application.
    fn named(file: &str, directory: &str) -> Option<Self> {
        // The shell takes a path in quotes as well.
        let file = file.trim().trim_matches('"');
        let path = match scheme_of(file) {
            Some(scheme) if scheme == "file" => path_of_link(file)?,
            Some(scheme) => {
                return Some(Self {
                    target: scheme,
                    name: file.to_string(),
                });
            }
            None => PathBuf::from(file),
        };
        let path = std::path::absolute(Path::new(directory).join(path)).ok()?;
        if !path.is_file() {
            return None;
        }
        let extension = path.extension()?.to_string_lossy().to_lowercase();
        Some(Self {
            target: format!(".{extension}"),
            name: path.to_string_lossy().into_owned(),
        })
    }
}

/// The scheme of a link in lower case (RFC 3986, 3.1). One letter is a drive.
fn scheme_of(file: &str) -> Option<String> {
    let (scheme, _) = file.split_once(':')?;
    let is_scheme = scheme.len() > 1
        && scheme.starts_with(|first: char| first.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'));
    is_scheme.then(|| scheme.to_ascii_lowercase())
}

fn path_of_link(link: &str) -> Option<PathBuf> {
    let link = to_wide(link);
    let mut path = vec![0_u16; LONGEST_PATH];
    let mut length = LONGEST_PATH as u32;
    // SAFETY: the link is NUL-terminated, and the buffer has the length given.
    let result = unsafe { PathCreateFromUrlW(link.as_ptr(), path.as_mut_ptr(), &mut length, 0) };
    (result == S_OK).then(|| PathBuf::from(String::from_utf16_lossy(&path[..length as usize])))
}

/// `name` as one argument of a command line.
///
/// # Why a quote is encoded
/// Only a link can have one. It may come from anywhere, and what follows the quote would be further
/// arguments of the program. A `\` before the closing quote would take the quote's meaning away.
fn quoted(name: &str) -> String {
    let name = name.replace('"', "%22");
    let trailing = name.len() - name.trim_end_matches('\\').len();
    format!("\"{name}{}\"", "\\".repeat(trailing))
}

/// Whether Windows would open `target` with a program that is neither its own nor in the root.
fn is_opened_by_the_pc(target: &str) -> bool {
    // A Store app has no path here, only a name: its package and the application in it.
    let program = match named_by_windows(target, ASSOCSTR_EXECUTABLE) {
        Some(program) => PathBuf::from(program),
        None => match named_by_windows(target, ASSOCSTR_APPID)
            .as_deref()
            .and_then(package_folder)
        {
            Some(folder) => folder,
            None => return false,
        },
    };
    // A program that is opened by itself has no path here. Ex: `%1`
    program.is_absolute()
        && ![windows_folder(), init_paths().root.clone()]
            .iter()
            .any(|folder| lies_in(&program, folder))
}

/// What Windows names for opening `target`, or `None` when it has no answer of this kind.
fn named_by_windows(target: &str, wanted: ASSOCSTR) -> Option<String> {
    let flags = match target.starts_with('.') {
        true => ASSOCF_NONE,
        false => ASSOCF_IS_PROTOCOL,
    };
    let target = to_wide(target);
    let mut answer = vec![0_u16; LONGEST_PATH];
    let mut length = LONGEST_PATH as u32;
    // SAFETY: the name is NUL-terminated, and the buffer has the length given.
    let result = unsafe {
        AssocQueryStringW(
            flags,
            wanted,
            target.as_ptr(),
            w!("open"),
            answer.as_mut_ptr(),
            &mut length,
        )
    };
    (result == S_OK).then(|| wide_to_string(answer.as_ptr()))
}

/// The folder of the package that the Store app `app` belongs to. Ex: `Family_publisher!App`
fn package_folder(app: &str) -> Option<PathBuf> {
    let (family, _) = app.split_once('!')?;
    let family = to_wide(family);
    let (mut count, mut length) = (0, 0);
    // SAFETY: the name is NUL-terminated; without buffers the function only tells their sizes.
    unsafe {
        GetPackagesByPackageFamily(
            family.as_ptr(),
            &mut count,
            std::ptr::null_mut(),
            &mut length,
            std::ptr::null_mut(),
        )
    };
    if count == 0 {
        return None;
    }
    let mut names = vec![std::ptr::null_mut(); count as usize];
    let mut text = vec![0_u16; length as usize];
    let mut folder = vec![0_u16; LONGEST_PATH];
    let mut room = LONGEST_PATH as u32;
    // SAFETY: the buffers have the sizes given; each name points into `text`, which lives on.
    let found = unsafe {
        GetPackagesByPackageFamily(
            family.as_ptr(),
            &mut count,
            names.as_mut_ptr(),
            &mut length,
            text.as_mut_ptr(),
        ) == ERROR_SUCCESS
            && GetPackagePathByFullName(*names.first()?, &mut room, folder.as_mut_ptr()) == ERROR_SUCCESS
    };
    found.then(|| PathBuf::from(wide_to_string(folder.as_ptr())))
}

fn windows_folder() -> PathBuf {
    let mut folder = vec![0_u16; LONGEST_PATH];
    // SAFETY: the buffer has the length given.
    let length = unsafe { GetWindowsDirectoryW(folder.as_mut_ptr(), LONGEST_PATH as u32) };
    PathBuf::from(String::from_utf16_lossy(&folder[..length as usize]))
}

fn lies_in(path: &Path, folder: &Path) -> bool {
    let mut parts = path.components();
    folder.components().all(|expected| {
        parts
            .next()
            .is_some_and(|part| part.as_os_str().eq_ignore_ascii_case(expected.as_os_str()))
    })
}

/// Tells applications that look for the program themselves what opening would start.
unsafe extern "system" fn hook_assoc_query_string_w(
    flags: ASSOCF,
    wanted: ASSOCSTR,
    name: PCWSTR,
    verb: PCWSTR,
    answer: PWSTR,
    length: *mut u32,
) -> HRESULT {
    // SAFETY: the strings are the caller's, null or NUL-terminated, and so are the buffer and its
    // length, under the contract of AssocQueryStringW.
    unsafe {
        if matches!(wanted, ASSOCSTR_COMMAND | ASSOCSTR_EXECUTABLE)
            && !length.is_null()
            && is_open(&wide_to_string(verb))
            && let Some(handler) = handler_of(&wide_to_string(name))
        {
            match handler {
                Handler::Host => {}
                Handler::Refuse(_) => return NO_ASSOCIATION,
                Handler::Start { program, arguments } => {
                    let program = program.to_string_lossy();
                    let text = match wanted {
                        ASSOCSTR_EXECUTABLE => program.into_owned(),
                        _ if arguments.is_empty() => format!("\"{program}\" \"%1\""),
                        _ => format!("\"{program}\" {arguments} \"%1\""),
                    };
                    return give(&text, answer, length);
                }
            }
        }
        let real: FnAssocQueryStringW = std::mem::transmute(load_trampoline(&REAL_ASSOC_QUERY_STRING_W));
        real(flags, wanted, name, verb, answer, length)
    }
}

/// `HRESULT_FROM_WIN32(ERROR_NO_ASSOCIATION)`, the function's answer when nothing opens it.
const NO_ASSOCIATION: HRESULT = (0x8007_0000 | ERROR_NO_ASSOCIATION).cast_signed();

fn handler_of(name: &str) -> Option<Handler> {
    // Most calls ask about a class by its name, which the table never holds.
    read_table().ok()?.targets.remove(&name.to_lowercase())
}

/// Answers as AssocQueryStringW does: the length with `S_FALSE` when there is no buffer, and
/// `E_POINTER` when it is too small.
///
/// # Safety
/// `length` must be writable and hold the size of `answer`, which may be null.
unsafe fn give(text: &str, answer: PWSTR, length: *mut u32) -> HRESULT {
    const E_POINTER: HRESULT = 0x8000_4003_u32.cast_signed();
    let text = to_wide(text);
    // SAFETY: per the contract; nothing is written beyond the size the caller gave.
    unsafe {
        let room = std::mem::replace(&mut *length, text.len() as u32);
        if answer.is_null() {
            return S_FALSE;
        }
        if (room as usize) < text.len() {
            return E_POINTER;
        }
        std::ptr::copy_nonoverlapping(text.as_ptr(), answer, text.len());
    }
    S_OK
}

pub(super) fn init_hooks() {
    let shlwapi = crate::host_modules::loaded(w!("shlwapi.dll"));
    hook_export(
        shlwapi,
        "AssocQueryStringW",
        &REAL_ASSOC_QUERY_STRING_W,
        hook_assoc_query_string_w as *mut std::ffi::c_void,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_counts_by_its_scheme_and_a_file_by_its_extension() {
        let folder = tempfile::tempdir().expect("folder");
        let file = folder.path().join("a b.PDF");
        std::fs::write(&file, "").expect("file");
        std::fs::create_dir(folder.path().join("folder.pdf")).expect("folder");
        let directory = folder.path().to_str().expect("a Unicode path");
        let path = file.to_str().expect("a Unicode path").to_string();
        let link = format!("file:///{}", path.replace('\\', "/").replace(' ', "%20"));
        let named = |name: &str| Document::named(name, directory).map(|found| (found.target, found.name));
        let document = |target: &str, name: &str| Some((target.to_string(), name.to_string()));

        assert_eq!(named("HTTPS://a.b/c.pdf"), document("https", "HTTPS://a.b/c.pdf"));
        for name in ["a b.PDF", "\"a b.PDF\"", &path, &link] {
            assert_eq!(named(name), document(".pdf", &path), "{name}");
        }
        for name in ["folder.pdf", "missing.pdf", directory, r"C:\Windows"] {
            assert_eq!(named(name), None, "{name}");
        }
    }

    #[test]
    fn a_store_app_of_windows_lies_in_its_folder() {
        let settings = "windows.immersivecontrolpanel_cw5n1h2txyewy!microsoft.windows.immersivecontrolpanel";
        let folder = package_folder(settings).expect("every Windows has its Settings");
        assert!(lies_in(&folder, &windows_folder()), "{}", folder.display());
        assert_eq!(package_folder("No.Such.App_8wekyb3d8bbwe!App"), None);
        assert_eq!(package_folder("Chrome"), None);
    }

    #[test]
    fn a_link_cannot_add_arguments() {
        assert_eq!(quoted(r#"https://a/" --flag"#), r#""https://a/%22 --flag""#);
        assert_eq!(quoted(r"https://a/\"), r#""https://a/\\""#);
    }
}
