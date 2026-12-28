//! The rights an application is started with: those of an ordinary user, unless its entry asks for
//! an administrator's (ADR-012).

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use windows_sys::Win32::Foundation::{ERROR_CANCELLED, GENERIC_ALL, HANDLE};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, CreateRestrictedToken, CreateWellKnownSid,
    GetLengthSid, GetTokenInformation, ImpersonateLoggedOnUser, InitializeAcl, LUA_TOKEN, PSID, RevertToSelf,
    SECURITY_MAX_SID_SIZE, SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS,
    TOKEN_MANDATORY_LABEL, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenDefaultDacl, TokenElevation,
    TokenIntegrityLevel, TokenOwner, TokenUser, WELL_KNOWN_SID_TYPE, WinLocalSystemSid, WinMediumLabelSid,
};
use windows_sys::Win32::System::SystemServices::SE_GROUP_INTEGRITY;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::Shell::{
    SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};
use windows_sys::core::{BOOL, w};

/// Makes Windows start a program that demands administrator rights without them.
///
/// # Why in the application's environment
/// Windows reads it from the environment the new process receives, not from the caller's, and every
/// child inherits it: an updater or helper then starts as an ordinary child, with the engine,
/// where Windows would otherwise start it through a service, without.
pub(crate) const RUN_WITHOUT_ASKING: (&str, &str) = ("__COMPAT_LAYER", "RunAsInvoker");

pub(crate) fn runs_as_administrator() -> io::Result<bool> {
    let token = own_token(TOKEN_QUERY)?;
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut length = 0;
    // SAFETY: the buffer is `elevation`, of the size given.
    succeeded(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut length,
        )
    })?;
    Ok(elevation.TokenIsElevated != 0)
}

/// This user without administrator rights, as Windows itself starts an administrator's programs.
///
/// # Why derived from this process
/// A process may always start another with less than it has itself. That works on every PC, also
/// where the user account control is off, and the application keeps this console, its standard
/// streams and its exit code, which starting it through Explorer would lose.
#[derive(Debug)]
pub(crate) struct OrdinaryUser {
    token: OwnedHandle,
}

impl OrdinaryUser {
    pub(crate) fn from_own_rights() -> io::Result<Self> {
        let own = own_token(TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT)?;
        let mut token: HANDLE = std::ptr::null_mut();
        // SAFETY: no list of SIDs or privileges is passed; the new token is owned below.
        let token = unsafe {
            succeeded(CreateRestrictedToken(
                own.as_raw_handle(),
                LUA_TOKEN,
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
                &mut token,
            ))?;
            OwnedHandle::from_raw_handle(token)
        };
        let ordinary = Self { token };
        ordinary.own_what_it_creates()?;
        ordinary.lower_integrity()?;
        Ok(ordinary)
    }

    pub(crate) fn token(&self) -> HANDLE {
        self.token.as_raw_handle()
    }

    /// Fails with what to do when this user cannot write to `folder`, where the portable root keeps
    /// the applications' state.
    ///
    /// An application that cannot save its state starts and then loses what the user does in it.
    pub(crate) fn verify_can_write(&self, folder: &Path, root: &Path) -> Result<()> {
        // SAFETY: the token is this value's own; the thread gets its rights back below.
        succeeded(unsafe { ImpersonateLoggedOnUser(self.token()) })
            .context("Failed to check the folder's permissions")?;
        let written = tempfile::tempfile_in(folder);
        // SAFETY: takes no arguments.
        let restored = succeeded(unsafe { RevertToSelf() });
        // Why a panic: this thread would go on with the wrong rights.
        restored.expect("invariant: a thread can always drop an impersonation it started");
        match written {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => bail!(
                "Only an administrator can write to '{}', and applications run without administrator rights. \
                 Move the folder to a place you can write to, such as your user folder or a USB drive",
                root.display()
            ),
            Err(error) => Err(error).with_context(|| format!("Failed to write to '{}'", folder.display())),
        }
    }

    /// Makes the user the owner of what the application creates, with access to it.
    ///
    /// Both defaults name the administrators of the token this one was made from. The application
    /// is not one of them, and could not open its own pipes and events.
    fn own_what_it_creates(&self) -> io::Result<()> {
        let mut user = self.user()?;
        // SAFETY: `user` holds the TOKEN_USER Windows wrote, with the SID it points to.
        let user_sid = unsafe { (*user.as_mut_ptr().cast::<TOKEN_USER>()).User.Sid };
        self.set(TokenOwner, &TOKEN_OWNER { Owner: user_sid })?;

        let mut system = well_known_sid(WinLocalSystemSid)?;
        let mut access = access_list_for(&[user_sid, system.as_mut_ptr().cast()])?;
        self.set(
            TokenDefaultDacl,
            &TOKEN_DEFAULT_DACL {
                DefaultDacl: access.as_mut_ptr().cast(),
            },
        )
    }

    fn lower_integrity(&self) -> io::Result<()> {
        let mut medium = well_known_sid(WinMediumLabelSid)?;
        self.set(
            TokenIntegrityLevel,
            &TOKEN_MANDATORY_LABEL {
                Label: SID_AND_ATTRIBUTES {
                    Sid: medium.as_mut_ptr().cast(),
                    Attributes: SE_GROUP_INTEGRITY as u32,
                },
            },
        )
    }

    fn set<T>(&self, class: TOKEN_INFORMATION_CLASS, value: &T) -> io::Result<()> {
        // SAFETY: `value` is the structure `class` names, and what it points to outlives the call.
        succeeded(unsafe {
            SetTokenInformation(
                self.token(),
                class,
                std::ptr::from_ref(value).cast(),
                size_of::<T>() as u32,
            )
        })
    }

    /// A `TOKEN_USER` and the SID it points to, in one buffer aligned for both.
    fn user(&self) -> io::Result<Vec<u64>> {
        let size = size_of::<TOKEN_USER>() + SECURITY_MAX_SID_SIZE as usize;
        let mut buffer = vec![0u64; size.div_ceil(size_of::<u64>())];
        let mut length = 0;
        // SAFETY: the buffer has the size given.
        succeeded(unsafe {
            GetTokenInformation(
                self.token(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size as u32,
                &mut length,
            )
        })?;
        Ok(buffer)
    }
}

fn own_token(access: u32) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the pseudo-handle needs no closing; the token is owned as soon as it is returned.
    unsafe {
        succeeded(OpenProcessToken(GetCurrentProcess(), access, &mut token))?;
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

fn well_known_sid(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Vec<u32>> {
    let mut size = SECURITY_MAX_SID_SIZE;
    let mut sid = vec![0u32; (size as usize).div_ceil(size_of::<u32>())];
    // SAFETY: the buffer holds the largest SID there is, and is aligned for one.
    succeeded(unsafe { CreateWellKnownSid(kind, std::ptr::null_mut(), sid.as_mut_ptr().cast(), &mut size) })?;
    Ok(sid)
}

/// An access list that gives each of `sids` full access.
fn access_list_for(sids: &[PSID]) -> io::Result<Vec<u32>> {
    // An entry's last field is the first four bytes of its SID.
    let entry = size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>();
    let size = sids.iter().fold(size_of::<ACL>(), |size, &sid| {
        // SAFETY: the callers pass valid SIDs.
        size + entry + unsafe { GetLengthSid(sid) } as usize
    });
    let mut list = vec![0u32; size.div_ceil(size_of::<u32>())];
    let acl = list.as_mut_ptr().cast::<ACL>();
    // SAFETY: the buffer is aligned for an ACL and has room for every entry.
    unsafe {
        succeeded(InitializeAcl(acl, size as u32, ACL_REVISION))?;
        for &sid in sids {
            succeeded(AddAccessAllowedAce(acl, ACL_REVISION, GENERIC_ALL, sid))?;
        }
    }
    Ok(list)
}

/// Has Windows ask the user, and starts `ppm` as administrator to run the application.
///
/// # Why `ppm` and not the application
/// Windows starts such a program through a service, so the application would run before the engine
/// could be put into it. The `ppm` started this way isolates it as always.
pub(crate) fn start_ppm_as_administrator(
    root: &Path,
    arguments: &str,
    console: ConsoleWindow,
) -> Result<OwnedHandle> {
    let ppm = ppm_executable(root)?;
    let wide = |text: &OsStr| text.encode_wide().chain([0]).collect::<Vec<u16>>();
    let (file, directory) = (wide(ppm.as_os_str()), wide(root.as_os_str()));
    let arguments = wide(&OsString::from(arguments));
    // SAFETY: a zeroed structure is a valid initial state.
    let mut request: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    request.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    // Why no UI: a refusal by policy would otherwise wait in an error box, which nobody sees when
    //      `ppm` was started by a script. The question itself is not affected.
    request.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    request.lpVerb = w!("runas");
    request.lpFile = file.as_ptr();
    request.lpParameters = arguments.as_ptr();
    request.lpDirectory = directory.as_ptr();
    request.nShow = match console {
        ConsoleWindow::Shown => SW_SHOWNORMAL,
        ConsoleWindow::Hidden => SW_HIDE,
    };
    // SAFETY: every string is NUL-terminated and outlives the call.
    if let Err(error) = succeeded(unsafe { ShellExecuteExW(&mut request) }) {
        if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
            bail!("It needs administrator rights, and Windows was not allowed to give them");
        }
        return Err(error).with_context(|| format!("Failed to start '{}' as administrator", ppm.display()));
    }
    // SAFETY: SEE_MASK_NOCLOSEPROCESS hands over the handle of the process a successful call made.
    Ok(unsafe { OwnedHandle::from_raw_handle(request.hProcess) })
}

/// Whether the console Windows gives the new `ppm` is of use to the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleWindow {
    Shown,
    Hidden,
}

/// The command line `ppm`: this program itself, or the one beside the desktop app.
fn ppm_executable(root: &Path) -> Result<PathBuf> {
    let own = std::env::current_exe().context("Failed to find this program's own file")?;
    if own
        .file_stem()
        .is_some_and(|name| name.eq_ignore_ascii_case("ppm"))
    {
        return Ok(own);
    }
    let beside = root.join("ppm.exe");
    if !beside.is_file() {
        bail!(
            "'{}' is missing; it starts applications as administrator",
            beside.display()
        );
    }
    Ok(beside)
}

fn succeeded(result: BOOL) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
