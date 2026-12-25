//! The user's folders as the registry records them, and a Windows component that finds its folder
//! that way instead of asking the shell.

use std::ffi::c_void;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, S_OK};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegEnumValueW, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::core::{GUID, HRESULT};

use super::{MAX_PATH_CHARS, expect_folder, folder_under};
use crate::support::{from_wide_ptr, to_wide};

const EXPLORER: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer";

/// Value names Windows gives every user, and the folder's place in a profile.
const RECORDED: [(&str, &str); 4] = [
    ("AppData", r"AppData\Roaming"),
    ("Local AppData", r"AppData\Local"),
    ("Personal", "Documents"),
    ("Desktop", "Desktop"),
];

pub(super) fn run(home: &Path) -> Result<(), String> {
    for key in ["User Shell Folders", "Shell Folders"] {
        let path = format!(r"{EXPLORER}\{key}");
        let listed = listed_values(&path)?;
        for (name, place) in RECORDED {
            // Why: an account whose profile was never opened by Explorer lacks some of them.
            let Some((_, text)) = listed
                .iter()
                .find(|(listed, _)| listed.eq_ignore_ascii_case(name))
            else {
                println!("  -> {key} ({name}): skipped, the host has no such value");
                continue;
            };
            let expected = folder_under(home, place);
            expect_folder(key, name, read_value(&path, name)?, &expected)?;
            expect_folder(&format!("{key}, listed"), name, text.clone(), &expected)?;
        }
    }
    spell_checker_writes_under(home)
}

fn read_value(path: &str, name: &str) -> Result<String, String> {
    let mut text = [0u16; MAX_PATH_CHARS];
    let mut bytes = size_of_val(&text) as u32;
    // SAFETY: both names are NUL-terminated and the buffer has the size passed.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            to_wide(path).as_ptr(),
            to_wide(name).as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            text.as_mut_ptr().cast(),
            &mut bytes,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("RegGetValueW({path}, {name}) failed: {status}"));
    }
    // SAFETY: the API terminates every string it returns.
    Ok(unsafe { from_wide_ptr(text.as_ptr()) })
}

fn listed_values(path: &str) -> Result<Vec<(String, String)>, String> {
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: the path is NUL-terminated; `key` receives an open key, closed below.
    let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, to_wide(path).as_ptr(), 0, KEY_READ, &mut key) };
    if status != ERROR_SUCCESS {
        return Err(format!("RegOpenKeyExW({path}) failed: {status}"));
    }
    let mut values = Vec::new();
    for index in 0.. {
        let mut name = [0u16; MAX_PATH_CHARS];
        let mut name_chars = name.len() as u32;
        // One more character than the size passed, so the text always ends.
        let mut text = [0u16; MAX_PATH_CHARS + 1];
        let mut bytes = (MAX_PATH_CHARS * size_of::<u16>()) as u32;
        // SAFETY: both buffers are valid for the sizes passed.
        let status = unsafe {
            RegEnumValueW(
                key,
                index,
                name.as_mut_ptr(),
                &mut name_chars,
                ptr::null(),
                ptr::null_mut(),
                text.as_mut_ptr().cast(),
                &mut bytes,
            )
        };
        if status != ERROR_SUCCESS {
            break;
        }
        // SAFETY: both buffers end with a NUL.
        values.push(unsafe { (from_wide_ptr(name.as_ptr()), from_wide_ptr(text.as_ptr())) });
    }
    // SAFETY: `key` was opened above and is closed once.
    unsafe { RegCloseKey(key) };
    Ok(values)
}

/// The start of `ISpellCheckerFactory`'s method table (spellcheck.h).
#[repr(C)]
struct SpellCheckerFactoryMethods {
    query_interface: *const c_void,
    add_ref: *const c_void,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
    supported_languages: *const c_void,
    is_supported: unsafe extern "system" fn(*mut c_void, *const u16, *mut i32) -> HRESULT,
    create_spell_checker: unsafe extern "system" fn(*mut c_void, *const u16, *mut *mut c_void) -> HRESULT,
}

const CLSID_SPELL_CHECKER_FACTORY: GUID = GUID::from_u128(0x7ab36653_1796_484b_bdfa_e74f1db7c1dc);
const IID_ISPELL_CHECKER_FACTORY: GUID = GUID::from_u128(0x8e018a9d_2415_4677_bf08_794ea61f94bb);
const LANGUAGE: &str = "en-US";

/// Windows' spell checker creates the user's dictionaries when it starts.
fn spell_checker_writes_under(home: &Path) -> Result<(), String> {
    let language = to_wide(LANGUAGE);
    // SAFETY: COM is initialized for this thread before the factory is made; the factory's first
    // field is its method table, laid out as declared above. Each object is released once.
    unsafe {
        let started = CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32);
        if started < S_OK {
            return Err(format!("CoInitializeEx failed: 0x{started:08X}"));
        }
        let mut factory: *mut c_void = ptr::null_mut();
        let created = CoCreateInstance(
            &CLSID_SPELL_CHECKER_FACTORY,
            ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_ISPELL_CHECKER_FACTORY,
            &mut factory,
        );
        if created != S_OK {
            return Err(format!("the spell checker did not start: 0x{created:08X}"));
        }
        let methods = &**factory.cast::<*const SpellCheckerFactoryMethods>();
        let mut supported = 0;
        let asked = (methods.is_supported)(factory, language.as_ptr(), &mut supported);
        if asked != S_OK || supported == 0 {
            (methods.release)(factory);
            println!("  -> Spell checker: skipped, Windows has no {LANGUAGE} dictionary here");
            return Ok(());
        }
        let mut checker: *mut c_void = ptr::null_mut();
        let created = (methods.create_spell_checker)(factory, language.as_ptr(), &mut checker);
        if created != S_OK {
            (methods.release)(factory);
            return Err(format!("CreateSpellChecker({LANGUAGE}) failed: 0x{created:08X}"));
        }
        // Both interfaces begin with the three methods of IUnknown.
        let checker_methods = &**checker.cast::<*const SpellCheckerFactoryMethods>();
        (checker_methods.release)(checker);
        (methods.release)(factory);
    }

    let dictionary = home.join(r"AppData\Roaming\Microsoft\Spelling\en-US\default.exc");
    if !dictionary.is_file() {
        return Err(format!(
            "the spell checker did not create '{}'",
            dictionary.display()
        ));
    }
    println!("  -> Spell checker: created '{}'", dictionary.display());
    Ok(())
}
