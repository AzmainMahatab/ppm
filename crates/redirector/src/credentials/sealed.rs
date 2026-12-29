//! Data an application has encrypted for the user, readable wherever the portable root goes.
//!
//! `CryptProtectData` ties data to the Windows account of one PC, so a browser's saved sign-ins could
//! not be read on the next one. The engine encrypts with a key of the portable root instead. The key
//! lies beside the data: whoever holds the root can read both (ADR-013). Encrypting still matters to
//! the application, which expects changed data and a wrong `entropy` to be refused.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aes_gcm::aead::{Aead, Generate, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};

use crate::file_lock::FileLock;
use crate::locks::Mutex;

/// Starts every blob of the engine. Windows' own start with `01 00 00 00 D0 8C 9D DF`.
const MARK: &[u8; 8] = b"PPMSEAL\x01";
const NONCE_BYTES: usize = 12;

/// What an application protected: the data, and the description it gave, as UTF-16 bytes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Secret {
    pub(crate) data: Vec<u8>,
    pub(crate) description: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Opened {
    Secret(Secret),
    /// Not a blob of the engine: one Windows made, for this PC.
    Foreign,
    /// Changed, cut short, made with another entropy or by another portable root.
    Refused,
}

pub(crate) struct Sealer(Aes256Gcm);

impl Sealer {
    /// The sealer of the running application's root, whose key is made on first use.
    ///
    /// Why only success is kept: a drive that was write-protected for a moment must not leave the
    /// application without its secrets until it is restarted.
    pub(crate) fn of_root() -> io::Result<&'static Self> {
        static SEALER: OnceLock<Sealer> = OnceLock::new();
        if let Some(sealer) = SEALER.get() {
            return Ok(sealer);
        }
        // Why: one thread at a time asks for the key's file lock, which its owner holds against this
        // process too.
        static MAKING: Mutex<()> = Mutex::new(());
        let _making = MAKING.lock();
        let key = KeyFile::new(crate::paths::init_paths().system_dir.join("secrets.key")).read_or_create()?;
        Ok(SEALER.get_or_init(|| Self::new(&key)))
    }

    fn new(key: &Key<Aes256Gcm>) -> Self {
        Self(Aes256Gcm::new(key))
    }

    /// `None` for data beyond what the cipher takes (64 GiB), which no caller's `u32` size reaches.
    pub(crate) fn seal(&self, secret: &Secret, entropy: &[u8]) -> Option<Vec<u8>> {
        let nonce = Nonce::generate();
        let mut content = u32::try_from(secret.description.len())
            .ok()?
            .to_le_bytes()
            .to_vec();
        content.extend_from_slice(&secret.description);
        content.extend_from_slice(&secret.data);
        let encrypted = self
            .0
            .encrypt(
                &nonce,
                Payload {
                    msg: &content,
                    aad: entropy,
                },
            )
            .ok()?;
        Some([MARK.as_slice(), &nonce, &encrypted].concat())
    }

    pub(crate) fn open(&self, blob: &[u8], entropy: &[u8]) -> Opened {
        let Some(body) = body_of(blob) else {
            return Opened::Foreign;
        };
        self.open_body(body, entropy)
            .map_or(Opened::Refused, Opened::Secret)
    }

    fn open_body(&self, body: &[u8], entropy: &[u8]) -> Option<Secret> {
        let (nonce, encrypted) = body.split_first_chunk::<NONCE_BYTES>()?;
        let content = self
            .0
            .decrypt(
                &(*nonce).into(),
                Payload {
                    msg: encrypted,
                    aad: entropy,
                },
            )
            .ok()?;
        let (length, rest) = content.split_first_chunk::<4>()?;
        let (description, data) = rest.split_at_checked(u32::from_le_bytes(*length) as usize)?;
        Some(Secret {
            data: data.to_vec(),
            description: description.to_vec(),
        })
    }
}

/// The content after the mark, when the engine made the blob.
pub(crate) fn body_of(blob: &[u8]) -> Option<&[u8]> {
    blob.strip_prefix(MARK.as_slice())
}

/// The key of a portable root, as hexadecimal text.
struct KeyFile {
    path: PathBuf,
}

impl KeyFile {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Processes of one application start together, so the first one makes the key while the others
    /// wait: two keys would leave one process's secrets unreadable.
    ///
    /// # Errors
    /// The key cannot be read or written, or the file holds something else. A damaged key is never
    /// replaced, because everything encrypted with it would be lost with the chance to repair it.
    fn read_or_create(&self) -> io::Result<Key<Aes256Gcm>> {
        if let Some(key) = self.read()? {
            return Ok(key);
        }
        let lock = FileLock::open(&self.path.with_extension("lock"));
        let _exclusive = lock.exclusive()?;
        if let Some(key) = self.read()? {
            return Ok(key);
        }
        let key = Key::<Aes256Gcm>::generate();
        write_in_one_step(&self.path, hex::encode(key).as_bytes())?;
        Ok(key)
    }

    fn read(&self) -> io::Result<Option<Key<Aes256Gcm>>> {
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut key = Key::<Aes256Gcm>::default();
        hex::decode_to_slice(text.trim(), &mut key).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("'{}' is not a key: {e}", self.path.display()),
            )
        })?;
        Ok(Some(key))
    }
}

/// The caller holds the lock of `path`, so the temporary name needs no part of its own.
fn write_in_one_step(path: &Path, content: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("new");
    fs::write(&temporary, content)?;
    fs::rename(&temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealer() -> Sealer {
        Sealer::new(&Key::<Aes256Gcm>::from([7; 32]))
    }

    fn secret() -> Secret {
        Secret {
            data: b"password".to_vec(),
            description: b"n\0o\0t\0e\0".to_vec(),
        }
    }

    #[test]
    fn a_secret_opens_only_unchanged_and_with_its_entropy() {
        let blob = sealer().seal(&secret(), b"salt").expect("a short secret");

        assert_eq!(sealer().open(&blob, b"salt"), Opened::Secret(secret()));
        assert_eq!(sealer().open(&blob, b""), Opened::Refused);
        assert_eq!(sealer().open(&blob[..blob.len() - 1], b"salt"), Opened::Refused);
        assert_eq!(sealer().open(MARK, b"salt"), Opened::Refused);
        let mut changed = blob.clone();
        *changed.last_mut().expect("a blob is not empty") ^= 1;
        assert_eq!(sealer().open(&changed, b"salt"), Opened::Refused);
        let another_root = Sealer::new(&Key::<Aes256Gcm>::from([8; 32]));
        assert_eq!(another_root.open(&blob, b"salt"), Opened::Refused);
    }

    #[test]
    fn a_blob_of_windows_is_left_to_windows() {
        let windows_blob = [0x01, 0, 0, 0, 0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11];
        assert_eq!(sealer().open(&windows_blob, b""), Opened::Foreign);
        assert_eq!(sealer().open(b"", b""), Opened::Foreign);
    }

    #[test]
    fn a_root_keeps_one_key_and_a_damaged_one_is_not_replaced() {
        let folder = tempfile::tempdir().expect("tempdir");
        let path = folder.path().join("secrets.key");
        let key = || KeyFile::new(path.clone()).read_or_create();

        let first = key().expect("a key is made");
        assert_eq!(key().expect("the key is read"), first);

        fs::write(&path, "damaged").expect("write");
        assert_eq!(key().expect_err("not a key").kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read_to_string(&path).expect("read"), "damaged");
    }
}
