//! What kinds of application do with keys that exist only in the portable root: register a COM
//! class, copy, list, watch and duplicate keys, use transactions. And an application's own hive file,
//! which is not the host's registry at all.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Wdk::System::Registry::{KeyBasicInformation, NtEnumerateKey};
use windows_sys::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_FILE_NOT_FOUND,
    HANDLE, INVALID_HANDLE_VALUE, STATUS_NO_MORE_ENTRIES, STATUS_SUCCESS,
};
use windows_sys::Win32::Storage::FileSystem::{CommitTransaction, CreateTransaction};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoGetClassObject, CoInitializeEx, CoUninitialize,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, KEY_ALL_ACCESS, KEY_READ, REG_NOTIFY_CHANGE_LAST_SET, REG_SZ,
    RRF_RT_REG_SZ, RegCloseKey, RegCopyTreeW, RegCreateKeyExW, RegCreateKeyTransactedW, RegDeleteKeyW,
    RegDeleteTreeA, RegDeleteTreeW, RegDeleteValueW, RegGetValueW, RegLoadAppKeyW, RegNotifyChangeKeyValue,
    RegOpenKeyExW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{CreateEventW, GetCurrentProcess};
use windows_sys::core::GUID;

use crate::support::{to_ansi, to_wide};

/// An open key, closed when dropped.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: opened by this module and closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

fn check(api: &str, status: u32) -> Result<(), String> {
    match status {
        0 => Ok(()),
        _ => Err(format!("{api} returned {status}")),
    }
}

impl Key {
    fn create(parent: HKEY, path: &str) -> Result<Self, String> {
        let mut key = ptr::null_mut();
        // SAFETY: the name is NUL-terminated; `key` receives the handle.
        let status = unsafe {
            RegCreateKeyExW(
                parent,
                to_wide(path).as_ptr(),
                0,
                ptr::null(),
                0,
                KEY_ALL_ACCESS,
                ptr::null(),
                &mut key,
                ptr::null_mut(),
            )
        };
        check(&format!("RegCreateKeyExW({path})"), status)?;
        Ok(Self(key))
    }

    fn set(&self, name: &str, text: &str) -> Result<(), String> {
        let data = to_wide(text);
        // SAFETY: the name is NUL-terminated and `data` holds the size given.
        let status = unsafe {
            RegSetValueExW(
                self.0,
                to_wide(name).as_ptr(),
                0,
                REG_SZ,
                data.as_ptr().cast(),
                size_of_val(data.as_slice()) as u32,
            )
        };
        check(&format!("RegSetValueExW({name})"), status)
    }
}

/// The text of a value, or the error code of reading it.
fn text_of(parent: HKEY, path: &str, name: &str) -> Result<String, u32> {
    let mut buffer = [0u16; 128];
    let mut size = size_of_val(&buffer) as u32;
    // SAFETY: the names are NUL-terminated and `buffer` holds `size` bytes.
    let status = unsafe {
        RegGetValueW(
            parent,
            to_wide(path).as_ptr(),
            to_wide(name).as_ptr(),
            RRF_RT_REG_SZ,
            ptr::null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut size,
        )
    };
    match status {
        0 => Ok(String::from_utf16_lossy(&buffer[..size as usize / 2 - 1])),
        _ => Err(status),
    }
}

fn expect<T: PartialEq + std::fmt::Debug>(what: &str, actual: T, expected: T) -> Result<(), String> {
    match actual == expected {
        true => Ok(()),
        false => Err(format!("{what}: {actual:?}, expected {expected:?}")),
    }
}

pub(super) fn run(root: &str) -> Result<(), String> {
    let root = format!(r"{root}\VirtualOnly");
    an_own_hive_file_is_changed()?;
    a_registered_class_is_found(&root)?;
    a_tree_is_copied_and_deleted(&root)?;
    entries_are_listed_by_the_kernel(&root)?;
    a_copy_of_a_handle_works_alone(&root)?;
    a_key_can_be_watched(&root)?;
    a_transacted_key_stays_in_the_overlay(&root)?;
    println!("  -> Keys of the portable root behave like Windows' own");
    Ok(())
}

/// Regression: every change to a hive an application loaded for itself was refused.
fn an_own_hive_file_is_changed() -> Result<(), String> {
    let file = std::env::temp_dir().join(format!("own-{}.hiv", std::process::id()));
    let mut hive = ptr::null_mut();
    // SAFETY: the path is NUL-terminated; `hive` receives the handle.
    let status = unsafe {
        RegLoadAppKeyW(
            to_wide(&file.to_string_lossy()).as_ptr(),
            &mut hive,
            KEY_ALL_ACCESS,
            0,
            0,
        )
    };
    check("RegLoadAppKeyW", status)?;
    let hive = Key(hive);

    let settings = Key::create(hive.0, "Settings")?;
    settings.set("Kept", "own")?;
    settings.set("Dropped", "own")?;
    expect(
        "a value of an own hive",
        text_of(hive.0, "Settings", "Kept"),
        Ok("own".to_string()),
    )?;
    // SAFETY: live keys and NUL-terminated names.
    unsafe {
        check(
            "RegDeleteValueW in an own hive",
            RegDeleteValueW(settings.0, to_wide("Dropped").as_ptr()),
        )?;
        expect(
            "a deleted value",
            text_of(hive.0, "Settings", "Dropped"),
            Err(ERROR_FILE_NOT_FOUND),
        )?;
        drop(settings);
        check(
            "RegDeleteKeyW in an own hive",
            RegDeleteKeyW(hive.0, to_wide("Settings").as_ptr()),
        )?;
    }
    expect(
        "a deleted key",
        text_of(hive.0, "Settings", "Kept"),
        Err(ERROR_FILE_NOT_FOUND),
    )
}

/// Regression: a class the application registered for its user was not found through
/// `HKEY_CLASSES_ROOT`, and COM failed with "the handle is invalid".
fn a_registered_class_is_found(root: &str) -> Result<(), String> {
    const CLASS: GUID = GUID::from_u128(0x5d9a1c70_3c55_4e0b_9b0b_7f1e1b7a0001);
    const CLASS_TEXT: &str = "{5D9A1C70-3C55-4E0B-9B0B-7F1E1B7A0001}";
    const IUNKNOWN: GUID = GUID::from_u128(0x00000000_0000_0000_c000_000000000046);

    let program = format!("PPMTestProbe.{}", root.rsplit('\\').nth(1).unwrap_or("Object"));
    let classes = Key::create(HKEY_CURRENT_USER, r"Software\Classes")?;
    Key::create(classes.0, &format!(r"{program}\CLSID"))?.set("", CLASS_TEXT)?;
    expect(
        "a class read through HKEY_CLASSES_ROOT",
        text_of(HKEY_CLASSES_ROOT, &format!(r"{program}\CLSID"), ""),
        Ok(CLASS_TEXT.to_string()),
    )?;

    let server = Key::create(classes.0, &format!(r"CLSID\{CLASS_TEXT}\InprocServer32"))?;
    let system = std::env::var("SystemRoot").map_err(|e| format!("SystemRoot: {e}"))?;
    server.set("", &format!(r"{system}\System32\shell32.dll"))?;
    server.set("ThreadingModel", "Both")?;
    let answer = std::thread::spawn(|| {
        let mut object: *mut c_void = ptr::null_mut();
        // SAFETY: COM is initialized and released on this thread alone; the pointers are live.
        unsafe {
            CoInitializeEx(ptr::null(), COINIT_MULTITHREADED as u32);
            let answer = CoGetClassObject(&CLASS, CLSCTX_INPROC_SERVER, ptr::null(), &IUNKNOWN, &mut object);
            CoUninitialize();
            answer
        }
    })
    .join()
    .map_err(|_| "asking for the class panicked".to_string())?;
    // The library does not know the class: this answer comes from the library itself, so COM found
    // the registration and loaded it.
    if answer != CLASS_E_CLASSNOTAVAILABLE {
        return Err(format!("COM answered {answer:#010X} for a registered class"));
    }
    for path in [program, format!(r"CLSID\{CLASS_TEXT}")] {
        // SAFETY: a live key and a NUL-terminated name.
        check("RegDeleteTreeW of a class", unsafe {
            RegDeleteTreeW(classes.0, to_wide(&path).as_ptr())
        })?;
    }
    Ok(())
}

/// Regression: copying failed with "the handle is invalid", and the ANSI delete left the key.
fn a_tree_is_copied_and_deleted(root: &str) -> Result<(), String> {
    let from = Key::create(HKEY_CURRENT_USER, &format!(r"{root}\From"))?;
    from.set("Kept", "top")?;
    Key::create(from.0, "Below")?.set("Kept", "below")?;
    let to = Key::create(HKEY_CURRENT_USER, &format!(r"{root}\To"))?;
    // SAFETY: live keys; no name copies the whole source.
    check("RegCopyTreeW", unsafe { RegCopyTreeW(from.0, ptr::null(), to.0) })?;
    expect("a copied value", text_of(to.0, "", "Kept"), Ok("top".to_string()))?;
    expect(
        "a copied value below",
        text_of(to.0, "Below", "Kept"),
        Ok("below".to_string()),
    )?;

    let path = to_ansi(&format!(r"{root}\To")).ok_or("the key's name has no ANSI form")?;
    // SAFETY: a NUL-terminated name.
    check("RegDeleteTreeA", unsafe {
        RegDeleteTreeA(HKEY_CURRENT_USER, path.as_ptr())
    })?;
    let mut gone = ptr::null_mut();
    // SAFETY: a NUL-terminated name; `gone` receives a handle only on success.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            to_wide(&format!(r"{root}\To")).as_ptr(),
            0,
            KEY_READ,
            &mut gone,
        )
    };
    expect("a key deleted with its tree", status, ERROR_FILE_NOT_FOUND)?;

    // SAFETY: a live key; without a name its contents go and the key stays.
    check("RegDeleteTreeW without a name", unsafe {
        RegDeleteTreeW(from.0, ptr::null())
    })?;
    expect(
        "a value of an emptied key",
        text_of(from.0, "", "Kept"),
        Err(ERROR_FILE_NOT_FOUND),
    )?;
    from.set("Kept", "again")
}

/// Regression: listing a key through `ntdll.dll` showed the host's entries only.
fn entries_are_listed_by_the_kernel(root: &str) -> Result<(), String> {
    let key = Key::create(HKEY_CURRENT_USER, &format!(r"{root}\Listed"))?;
    Key::create(key.0, "One")?;
    Key::create(key.0, "Two")?;
    let mut names = Vec::new();
    for index in 0.. {
        // KEY_BASIC_INFORMATION: a time and two numbers, the last the name's size, then the name.
        const HEADER: usize = 16;
        let mut buffer = [0u64; 16];
        let mut needed = 0;
        // SAFETY: `buffer` holds the size given and is aligned for the structure.
        let status = unsafe {
            NtEnumerateKey(
                key.0.cast(),
                index,
                KeyBasicInformation,
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                &mut needed,
            )
        };
        match status {
            STATUS_SUCCESS => {}
            STATUS_NO_MORE_ENTRIES => break,
            _ => return Err(format!("NtEnumerateKey returned {status:#010x}")),
        }
        let bytes = buffer
            .iter()
            .flat_map(|part| part.to_ne_bytes())
            .collect::<Vec<_>>();
        let units = bytes[HEADER..needed as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_ne_bytes(*unit))
            .collect::<Vec<_>>();
        names.push(String::from_utf16_lossy(&units));
    }
    expect(
        "the keys NtEnumerateKey lists",
        names,
        vec!["One".to_string(), "Two".to_string()],
    )
}

fn a_copy_of_a_handle_works_alone(root: &str) -> Result<(), String> {
    let key = Key::create(HKEY_CURRENT_USER, &format!(r"{root}\Duplicated"))?;
    key.set("Kept", "copied")?;
    let mut copy: HANDLE = ptr::null_mut();
    // SAFETY: a live handle of this process; `copy` receives the new one.
    let copied = unsafe {
        let this = GetCurrentProcess();
        DuplicateHandle(this, key.0.cast(), this, &mut copy, 0, 0, DUPLICATE_SAME_ACCESS)
    };
    if copied == 0 {
        return Err(format!("DuplicateHandle: {}", std::io::Error::last_os_error()));
    }
    drop(key);
    let copy = Key(copy.cast());
    expect(
        "a value through the copied handle",
        text_of(copy.0, "", "Kept"),
        Ok("copied".to_string()),
    )
}

fn a_key_can_be_watched(root: &str) -> Result<(), String> {
    let key = Key::create(HKEY_CURRENT_USER, &format!(r"{root}\Watched"))?;
    // SAFETY: an unnamed event, closed below; the wait it is given to ends with the process.
    unsafe {
        let changed = CreateEventW(ptr::null(), 1, 0, ptr::null());
        let status = RegNotifyChangeKeyValue(key.0, 0, REG_NOTIFY_CHANGE_LAST_SET, changed, 1);
        CloseHandle(changed);
        check("RegNotifyChangeKeyValue", status)
    }
}

/// Regression: a key created in a transaction was created on the host. The harness checks the host.
fn a_transacted_key_stays_in_the_overlay(root: &str) -> Result<(), String> {
    let path = format!(r"{root}\Transacted");
    // SAFETY: the names are NUL-terminated, the handles live until they are closed here.
    unsafe {
        let transaction = CreateTransaction(ptr::null_mut(), ptr::null_mut(), 0, 0, 0, 0, ptr::null_mut());
        if transaction == INVALID_HANDLE_VALUE {
            return Err(format!("CreateTransaction: {}", std::io::Error::last_os_error()));
        }
        let mut key = ptr::null_mut();
        let status = RegCreateKeyTransactedW(
            HKEY_CURRENT_USER,
            to_wide(&path).as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_ALL_ACCESS,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
            transaction,
            ptr::null(),
        );
        check("RegCreateKeyTransactedW", status)?;
        let written = Key(key).set("Kept", "committed");
        CommitTransaction(transaction);
        CloseHandle(transaction);
        written?;
    }
    expect(
        "a value written in a transaction",
        text_of(HKEY_CURRENT_USER, &path, "Kept"),
        Ok("committed".to_string()),
    )
}
