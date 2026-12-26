//! The named private keys an application saved, in the portable root.
//!
//! Kept readable, like the credentials: whoever holds the root can use them (SPEC 3.2).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::LazyLock;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::file_lock::FileLock;
use crate::persist::persist_state;

/// A property the application set on its key, as Windows passes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Property {
    pub(super) name: String,
    #[serde(with = "hex::serde")]
    pub(super) value: Vec<u8>,
}

/// A key in one of Windows' export forms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct SavedKey {
    /// The name as the application spelled it.
    pub(super) name: String,
    /// Windows' name of the algorithm. Ex: `ECDSA_P256`
    pub(super) algorithm: String,
    /// The name of the export form. Ex: `PRIVATEBLOB`
    pub(super) form: String,
    #[serde(with = "hex::serde")]
    pub(super) blob: Vec<u8>,
    /// What the application allowed (`NCRYPT_ALLOW_EXPORT_FLAG` and others).
    pub(super) export_policy: u32,
    pub(super) properties: Vec<Property>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Entry {
    Saved(SavedKey),
    /// A key of the host that the application deleted: it stays there, unseen.
    Deleted,
}

/// By [`id_of`].
pub(super) type Entries = BTreeMap<String, Entry>;

/// Windows ignores the case of ASCII letters in a key's name, and of no others.
pub(super) fn id_of(name: &str) -> String {
    name.to_ascii_lowercase()
}

pub(super) struct KeyStore {
    path: PathBuf,
    /// One change at a time in this process; the file lock orders the processes.
    lock: Mutex<FileLock>,
}

impl KeyStore {
    pub(super) fn of_root() -> &'static Self {
        static STORE: LazyLock<KeyStore> =
            LazyLock::new(|| KeyStore::new(crate::paths::init_paths().system_dir.join("keys.json")));
        &STORE
    }

    fn new(path: PathBuf) -> Self {
        let lock = Mutex::new(FileLock::open(&path.with_extension("lock")));
        Self { path, lock }
    }

    /// # Errors
    /// The file cannot be read, or holds something else. It is then never written over, because the
    /// keys in it cannot be made again.
    pub(super) fn read(&self) -> io::Result<Entries> {
        match fs::read(&self.path) {
            Ok(content) => serde_json::from_slice(&content).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("'{}' is damaged: {e}", self.path.display()),
                )
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Entries::new()),
            Err(e) => Err(e),
        }
    }

    fn change(&self, change: impl FnOnce(&mut Entries)) -> io::Result<()> {
        let lock = self.lock.lock();
        let _exclusive = lock.exclusive()?;
        let mut entries = self.read()?;
        change(&mut entries);
        persist_state(&self.path, &entries, "Saved keys")
    }

    pub(super) fn get(&self, name: &str) -> io::Result<Option<Entry>> {
        Ok(self.read()?.remove(&id_of(name)))
    }

    pub(super) fn save(&self, key: SavedKey) -> io::Result<()> {
        self.change(|entries| {
            entries.insert(id_of(&key.name), Entry::Saved(key));
        })
    }

    /// `host_has_one`: a key of that name on the host must not come into view instead.
    pub(super) fn delete(&self, name: &str, host_has_one: bool) -> io::Result<()> {
        self.change(|entries| {
            match host_has_one {
                true => entries.insert(id_of(name), Entry::Deleted),
                false => entries.remove(&id_of(name)),
            };
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(name: &str) -> SavedKey {
        SavedKey {
            name: name.to_string(),
            algorithm: "ECDSA_P256".to_string(),
            form: "PRIVATEBLOB".to_string(),
            blob: vec![1, 2, 3],
            export_policy: 3,
            properties: vec![Property {
                name: "Key Usage".to_string(),
                value: vec![2, 0, 0, 0],
            }],
        }
    }

    #[test]
    fn a_key_is_found_by_its_name_until_it_is_deleted() {
        let folder = tempfile::tempdir().expect("tempdir");
        let path = folder.path().join("keys.json");
        KeyStore::new(path.clone())
            .save(key("App-Identity-\u{c4}"))
            .expect("save");

        let next_start = KeyStore::new(path);
        let get = |name: &str| next_start.get(name).expect("readable");
        assert_eq!(
            get("app-IDENTITY-\u{c4}"),
            Some(Entry::Saved(key("App-Identity-\u{c4}")))
        );
        assert_eq!(get("App-Identity-\u{e4}"), None);

        next_start.delete("App-Identity-\u{c4}", false).expect("delete");
        assert_eq!(get("App-Identity-\u{c4}"), None);
        next_start.delete("Host-Key", true).expect("delete");
        assert_eq!(get("host-key"), Some(Entry::Deleted));
    }

    #[test]
    fn a_damaged_file_is_not_written_over() {
        let folder = tempfile::tempdir().expect("tempdir");
        let path = folder.path().join("keys.json");
        fs::write(&path, "damaged").expect("write");

        let store = KeyStore::new(path.clone());
        let error = store.save(key("New")).expect_err("the file is damaged");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read_to_string(&path).expect("read"), "damaged");
    }
}
