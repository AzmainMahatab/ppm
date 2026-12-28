//! The variables a child's engine needs, put back where the application left them out.
//!
//! # Why
//! The engine learns from its environment which profile it serves. Applications start some children
//! with an environment of their own making - Chromium's sandbox passes on a short list of variables -
//! and such a child could not tell whose registry and folders to use.

use std::ffi::{OsString, c_void};
use std::os::windows::ffi::{OsStrExt, OsStringExt};

use portable_profile::{BADGE_VARIABLE, PROFILE_DIR_VARIABLE, PROFILE_VARIABLE, ROOT_VARIABLE};
use windows_sys::Win32::System::Threading::CREATE_UNICODE_ENVIRONMENT;

use super::hooks::OwnEnvironment;
use crate::winstr::ansi_to_string;

const ENGINE_VARIABLES: [&str; 4] = [
    BADGE_VARIABLE,
    ROOT_VARIABLE,
    PROFILE_VARIABLE,
    PROFILE_DIR_VARIABLE,
];

/// The environment to create a child with.
pub(super) enum ChildEnvironment {
    /// What the caller passed has everything.
    Unchanged,
    /// A UTF-16 block to pass instead.
    Completed(Vec<u16>),
}

impl ChildEnvironment {
    /// # Safety
    /// `block` must be null, for this process's own environment, or an environment block in the
    /// encoding `flags` names.
    pub(super) unsafe fn complete(block: *const c_void, flags: u32) -> Self {
        let variables = engine_variables();
        if block.is_null() {
            // The usual case: an application that has not touched its variables.
            if ENGINE_VARIABLES
                .iter()
                .all(|name| std::env::var_os(name).is_some())
            {
                return Self::Unchanged;
            }
            let Some(own) = OwnEnvironment::copy() else {
                return Self::Unchanged;
            };
            // SAFETY: GetEnvironmentStringsW returns a UTF-16 block.
            return Self::with(unsafe { wide_entries(own.block()) }, &variables);
        }
        let entries = match flags & CREATE_UNICODE_ENVIRONMENT != 0 {
            // SAFETY: per the contract.
            true => unsafe { wide_entries(block.cast()) },
            // SAFETY: per the contract.
            false => unsafe { ansi_entries(block.cast()) },
        };
        Self::with(entries, &variables)
    }

    fn with(mut entries: Vec<OsString>, variables: &[(&str, OsString)]) -> Self {
        let mut is_complete = true;
        for (name, value) in variables {
            if entries.iter().any(|entry| name_of(entry) == *name) {
                continue;
            }
            is_complete = false;
            // Windows keeps the entries sorted by name, without case.
            let place = entries
                .iter()
                .position(|entry| name_of(entry).as_str() > *name)
                .unwrap_or(entries.len());
            let mut entry = OsString::from(format!("{name}="));
            entry.push(value);
            entries.insert(place, entry);
        }
        match is_complete {
            true => Self::Unchanged,
            false => Self::Completed(to_block(&entries)),
        }
    }

    /// The block and flags to pass for a call that was given `block` and `flags`.
    pub(super) fn arguments(&self, block: *const c_void, flags: u32) -> (*const c_void, u32) {
        match self {
            Self::Unchanged => (block, flags),
            Self::Completed(own) => (own.as_ptr().cast(), flags | CREATE_UNICODE_ENVIRONMENT),
        }
    }
}

fn engine_variables() -> [(&'static str, OsString); 4] {
    let paths = crate::paths::init_paths();
    [
        (BADGE_VARIABLE, paths.badge.to_value().into()),
        (ROOT_VARIABLE, paths.root.clone().into_os_string()),
        (PROFILE_VARIABLE, paths.profile_id()),
        (PROFILE_DIR_VARIABLE, paths.profile_dir.clone().into_os_string()),
    ]
}

/// The upper-case name of a `NAME=value` entry.
///
/// Why from the second character: the entries Windows keeps for each drive's directory have names
/// that start with the sign. Ex: `=C:=C:\Windows`
fn name_of(entry: &OsString) -> String {
    let text = entry.to_string_lossy();
    let end = text
        .char_indices()
        .skip(1)
        .find(|(_, character)| *character == '=')
        .map_or(text.len(), |(index, _)| index);
    text[..end].to_uppercase()
}

/// # Safety
/// `block` must be a UTF-16 environment block.
unsafe fn wide_entries(mut block: *const u16) -> Vec<OsString> {
    let mut entries = Vec::new();
    // SAFETY: each entry ends with a NUL, and an empty one ends the block.
    unsafe {
        while *block != 0 {
            let length = (0..).take_while(|&index| *block.add(index) != 0).count();
            entries.push(OsString::from_wide(std::slice::from_raw_parts(block, length)));
            block = block.add(length + 1);
        }
    }
    entries
}

/// # Safety
/// `block` must be an ANSI environment block.
unsafe fn ansi_entries(mut block: *const u8) -> Vec<OsString> {
    let mut entries = Vec::new();
    // SAFETY: as in `wide_entries`.
    unsafe {
        while *block != 0 {
            entries.push(OsString::from(ansi_to_string(block)));
            block = block.add(std::ffi::CStr::from_ptr(block.cast()).count_bytes() + 1);
        }
    }
    entries
}

fn to_block(entries: &[OsString]) -> Vec<u16> {
    entries
        .iter()
        .flat_map(|entry| entry.encode_wide().chain([0]))
        .chain([0])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn completed(entries: &[&str]) -> Option<Vec<OsString>> {
        let entries = entries.iter().map(OsString::from).collect();
        let variables = [
            (ROOT_VARIABLE, OsString::from(r"E:\Portable")),
            (PROFILE_VARIABLE, OsString::from("work")),
            (PROFILE_DIR_VARIABLE, OsString::from(r"E:\Portable\Profiles\work")),
        ];
        match ChildEnvironment::with(entries, &variables) {
            ChildEnvironment::Unchanged => None,
            // SAFETY: `to_block` ends every entry and the block.
            ChildEnvironment::Completed(block) => Some(unsafe { wide_entries(block.as_ptr()) }),
        }
    }

    #[test]
    fn missing_variables_are_put_in_their_sorted_place() {
        assert_eq!(
            completed(&[r"=C:=C:\Windows", "Path=x", "TEMP=y"]).expect("three were missing"),
            [
                r"=C:=C:\Windows",
                "Path=x",
                "PPM_PROFILE=work",
                r"PPM_PROFILE_DIR=E:\Portable\Profiles\work",
                r"PPM_ROOT=E:\Portable",
                "TEMP=y"
            ]
            .map(OsString::from)
        );
    }

    /// An application that starts `ppm run` for another profile names that one.
    #[test]
    fn variables_the_child_was_given_are_kept() {
        assert_eq!(
            completed(&["ppm_profile=a", r"PPM_PROFILE_DIR=E:\a", r"PPM_ROOT=E:\"]),
            None
        );
    }
}
