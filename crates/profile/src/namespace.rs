//! The names Windows sees for what runs in one profile of one portable root.

use std::fmt;
use std::path::Path;

/// `PPM.Portable.<root-hash-16hex>.<profile-hash-16hex>`.
///
/// # Why it names the root and the profile
/// The same application in two profiles, or unpacked at two roots, is two different machines, with
/// folders, a registry and credentials of its own each. Windows must not mix them up with one
/// another or with the application installed on the PC. The hashes are the same at every start, so
/// what the user pinned to the taskbar stays valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Namespace(String);

impl Namespace {
    pub fn new(root: &Path, profile_id: &str) -> Self {
        let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
        let root = canonical.to_string_lossy();
        // `canonicalize` adds the prefix; the hash must not depend on whether it succeeded.
        let root = root.strip_prefix(r"\\?\").unwrap_or(&root);
        Self(format!(
            "PPM.Portable.{:016x}.{:016x}",
            hash_ignoring_case(root),
            hash_ignoring_case(profile_id)
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name of the kernel object that exists while the process `process_id` runs in this
    /// profile.
    pub fn running_marker(&self, process_id: u32) -> String {
        format!(r"Local\{self}.running.{process_id}")
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// FNV-1a 64-bit. It only has to tell apart the few roots and profiles of one user, and is no
/// protection against someone who wants two of them to collide.
fn hash_ignoring_case(text: &str) -> u64 {
    text.to_lowercase()
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_profile_and_each_root_has_a_namespace_of_its_own() {
        let of = |root: &str, profile: &str| Namespace::new(Path::new(root), profile);
        let work = of(r"R:\Portable", "work");

        assert_ne!(work, of(r"R:\Portable", "personal"));
        assert_ne!(work, of(r"S:\Portable", "work"));
        // Windows treats both spellings as the same folder.
        assert_eq!(work, of(r"\\?\r:\portable", "Work"));
    }
}
