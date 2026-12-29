//! The registry a profile's applications see on top of the host's: its data, and the journal it is
//! kept in.
//!
//! # Why its own crate
//! The engine keeps it for the applications, and ppm reads what they registered. Nothing here calls
//! Windows.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedValue {
    pub val_type: u32,
    pub data_hex: String,
    // Intention: Remember the value name as the application spelled it.
    // Why: The index key is case-folded so lookups are case-insensitive, but an enumeration
    //      must hand back the caller's own casing - an application that writes "ProxyServer"
    //      and enumerates would otherwise be told its value is named "proxyserver", and code
    //      that compares the returned name case-sensitively breaks. Absent for entries written
    //      before this field existed, where the folded name is the only name on record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

impl SerializedValue {
    /// The text the value holds, or `None` for a value of another type or a damaged one.
    pub fn text(&self) -> Option<String> {
        // REG_SZ and REG_EXPAND_SZ.
        if !matches!(self.val_type, 1 | 2) {
            return None;
        }
        let units: Vec<u16> = hex::decode(&self.data_hex)
            .ok()?
            .as_chunks()
            .0
            .iter()
            .map(|&unit| u16::from_le_bytes(unit))
            // What follows the first NUL is not part of the text.
            .take_while(|&unit| unit != 0)
            .collect();
        String::from_utf16(&units).ok()
    }
}

fn is_not_set(flag: &bool) -> bool {
    !*flag
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedKey {
    #[serde(default)]
    pub values: HashMap<String, SerializedValue>,
    // Intention: Remember this key's own last segment as the application spelled it.
    // Why: Same reason as `SerializedValue::display_name`, for the subkey axis of an
    //      enumeration. Only the leaf segment is stored: a key's ancestors carry their own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "HashSet::is_empty")]
    pub deleted_values: HashSet<String>,
    #[serde(default, skip_serializing_if = "is_not_set")]
    pub is_tombstone: bool,
    // Intention: Mask every value the host holds for this key without enumerating them.
    // Why: RegDeleteTreeW deletes all values of a key, and a key re-created inside a deleted
    //      subtree must show nothing of the host copy. Both are wildcard masks - recording
    //      them as one flag keeps the operation O(1) instead of requiring a host enumeration
    //      to write one tombstone per value.
    #[serde(default, skip_serializing_if = "is_not_set")]
    pub host_values_masked: bool,
    // Intention: Mask every subkey the host holds under this key.
    // Why: Same two causes as `host_values_masked`, for the subkey axis. Ancestor resolution
    //      consults it so a host-only child that was never in the overlay still reads as gone.
    #[serde(default, skip_serializing_if = "is_not_set")]
    pub host_subkeys_masked: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VirtualRegistryData {
    pub keys: HashMap<String, SerializedKey>,
}

/// How the overlay answers a key-level question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyResolution {
    /// The overlay owns this key: it exists regardless of what the host holds.
    Virtual,
    /// A tombstone on the key itself, or a subtree mask on one of its ancestors, hides it.
    Masked,
    /// The overlay knows nothing about this key; the host answer stands.
    PassThrough,
}

/// Canonicalizes a registry path into the overlay's key space: uppercased, single-separator,
/// no leading or trailing separator.
///
/// # Why structural instead of `trim_matches`
/// Ancestor resolution walks the key one separator at a time, so every spelling of a path
/// must reduce to exactly one key. Two spellings addressing two entries would let a
/// tombstone on a parent miss its own children.
pub fn normalize_key(key: &str) -> String {
    let mut normalized = String::with_capacity(key.len());
    for segment in key_segments(key) {
        if !normalized.is_empty() {
            normalized.push('\\');
        }
        normalized.push_str(&normalized_segment(segment));
    }
    normalized
}

/// The non-empty segments of a registry path, in order.
///
/// One definition so `normalize_key` and `key_chain` cannot disagree about what a segment is;
/// they must agree, or a key's normalized form and its recorded display names would misalign.
fn key_segments(key: &str) -> impl Iterator<Item = &str> {
    key.split('\\').filter(|segment| !segment.is_empty())
}

/// Case-folds one path segment into the overlay's key space.
pub fn normalized_segment(segment: &str) -> String {
    segment.chars().flat_map(char::to_uppercase).collect()
}

pub fn normalize_val_name(val_name: &str) -> String {
    val_name.to_lowercase()
}

/// The key and each of its ancestors, nearest first, paired with the segment name as the
/// application spelled it.
///
/// # Ex
/// `HKCU\Software\MyApp` -> `[(HKCU\SOFTWARE\MYAPP, MyApp), (HKCU\SOFTWARE, Software), (HKCU, HKCU)]`
fn key_chain(key_path: &str) -> Vec<(String, String)> {
    let mut chain = Vec::new();
    let mut normalized = String::new();
    for segment in key_segments(key_path) {
        if !normalized.is_empty() {
            normalized.push('\\');
        }
        normalized.push_str(&normalized_segment(segment));
        chain.push((normalized.clone(), segment.to_string()));
    }
    chain.reverse();
    chain
}

/// Yields `norm_key` then each ancestor, nearest first, ending at the hive name.
fn key_and_ancestors(norm_key: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(norm_key), |candidate| {
        candidate.rsplit_once('\\').map(|(parent, _)| parent)
    })
}

/// Ancestor-aware key resolution: the nearest entry on the `key -> ... -> hive` chain decides.
///
/// # Why the nearest entry wins
/// A tombstone must mask host-only children that were never in the overlay, so resolution
/// cannot stop at an exact-match lookup. It must equally not mask a key the application
/// re-created after the delete, so a nearer live entry supersedes a farther tombstone -
/// which is exactly what `materialize_chain` maintains on every create and write.
impl VirtualRegistryData {
    pub fn resolve_key(&self, norm_key: &str) -> KeyResolution {
        for (depth, candidate) in key_and_ancestors(norm_key).enumerate() {
            let Some(node) = self.keys.get(candidate) else {
                continue;
            };
            let is_self = depth == 0;
            return match (is_self, node.is_tombstone) {
                (true, true) => KeyResolution::Masked,
                (true, false) => KeyResolution::Virtual,
                (false, true) => KeyResolution::Masked,
                (false, false) if node.host_subkeys_masked => KeyResolution::Masked,
                (false, false) => KeyResolution::PassThrough,
            };
        }
        KeyResolution::PassThrough
    }
}

/// Materializes `norm_key` and as many ancestors as the chain needs as live overlay entries.
///
/// # Why a key can be born masked
/// Creating a key inside a subtree the application already deleted must not resurrect the
/// host copy's values or children: the app asked for a fresh key. When the chain resolves as
/// `Masked`, the entries this call brings to life - new ones and revived tombstones - are
/// therefore born with both host masks set. A live ancestor the walk stops at is left as it
/// was: masking it would hide every host sibling of the re-created key.
///
/// # Invariant
/// On return, `data.keys[..]` holds the returned normalized key and it is not a tombstone.
fn materialize_chain(data: &mut VirtualRegistryData, key_path: &str) -> String {
    let chain = key_chain(key_path);
    let norm_key = chain
        .first()
        .map(|(normalized, _)| normalized.clone())
        .unwrap_or_default();
    let born_masked = data.resolve_key(&norm_key) == KeyResolution::Masked;

    for (depth, (candidate, display)) in chain.into_iter().enumerate() {
        let is_self = depth == 0;
        let existed = data.keys.contains_key(&candidate);
        let node = data.keys.entry(candidate).or_default();
        let comes_to_life = is_self || !existed || node.is_tombstone;

        node.is_tombstone = false;
        // First writer names the key: a later differently-cased reference must not rewrite the
        // spelling an enumeration has already been handing back.
        if node.display_name.is_none() {
            node.display_name = Some(display);
        }
        if born_masked && comes_to_life {
            node.host_values_masked = true;
            node.host_subkeys_masked = true;
        }

        // An ancestor that already had an entry settles the whole chain above it: either it
        // was live (so its own ancestors were never in question) or it was the tombstone that
        // masked this key, and clearing it is exactly the revival the caller asked for.
        if !is_self && existed {
            break;
        }
    }

    norm_key
}

/// Tombstones every overlay entry strictly under `norm_key`.
///
/// # Why the overlay descendants must be tombstoned too
/// Resolution lets the nearest entry win, so a live descendant entry left behind would
/// un-mask the deleted subtree. The trailing separator makes this a structural containment
/// test on the normalized key space, not a textual prefix guess.
fn tombstone_descendants(data: &mut VirtualRegistryData, norm_key: &str) {
    let prefix = format!("{norm_key}\\");
    for (path, node) in data.keys.iter_mut() {
        if path.starts_with(&prefix) {
            node.is_tombstone = true;
            node.values.clear();
            node.deleted_values.clear();
        }
    }
}

/// One durable mutation of the virtual registry.
///
/// Keys and value names are stored already normalized: the journal is the store's own log, not
/// an external interface, so replay must reproduce exactly what the live mutation produced.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RegistryOp {
    /// The first record of a compacted journal: how many times it has been compacted.
    ///
    /// Why: the number is how a process notices that the content before its read position was
    /// replaced. The length alone does not tell, once the journal has grown past that position.
    Epoch {
        number: u64,
    },
    /// A whole-hive image that *replaces* the reader's state.
    ///
    /// Written by compaction and by migration from the legacy `registry.json`. Replacing rather
    /// than merging is what makes compaction exact: the snapshot already encodes every
    /// tombstone and mask the collapsed ops produced.
    Snapshot {
        keys: HashMap<String, SerializedKey>,
    },
    CreateKey {
        key: String,
    },
    SetValue {
        key: String,
        name: String,
        val_type: u32,
        data_hex: String,
    },
    DeleteValue {
        key: String,
        name: String,
    },
    DeleteKey {
        key: String,
    },
    DeleteTree {
        key: String,
    },
}

impl RegistryOp {
    /// Applies this op to an in-memory hive.
    ///
    /// # Why replay and live mutation share this path
    /// A hive reloaded from the journal must be indistinguishable from the one the writes
    /// produced. Giving replay its own copy of the tombstone and mask rules is exactly how
    /// the two drift apart, so both go through here.
    ///
    /// # Why the op carries un-normalized text
    /// Records hold the key and value names as the application spelled them, and normalization
    /// happens here. That keeps the journal readable, keeps one normalization implementation,
    /// and is what lets an enumeration return the caller's own casing. Normalization is
    /// idempotent, so records written before this change - which already held folded names -
    /// replay to exactly the same hive.
    pub fn apply(&self, data: &mut VirtualRegistryData) {
        match self {
            // It describes the journal, not the hive.
            Self::Epoch { .. } => {}
            Self::Snapshot { keys } => {
                data.keys = keys.clone();
            }
            Self::CreateKey { key } => {
                materialize_chain(data, key);
            }

            Self::SetValue {
                key,
                name,
                val_type,
                data_hex,
            } => {
                let norm_key = materialize_chain(data, key);
                let norm_val = normalize_val_name(name);
                let node = data
                    .keys
                    .get_mut(&norm_key)
                    .expect("invariant: materialize_chain leaves the key present and live");
                node.deleted_values.remove(&norm_val);
                node.values.insert(
                    norm_val,
                    SerializedValue {
                        val_type: *val_type,
                        data_hex: data_hex.clone(),
                        display_name: Some(name.clone()),
                    },
                );
            }
            Self::DeleteValue { key, name } => {
                let norm_key = materialize_chain(data, key);
                let norm_val = normalize_val_name(name);
                let node = data
                    .keys
                    .get_mut(&norm_key)
                    .expect("invariant: materialize_chain leaves the key present and live");
                node.values.remove(&norm_val);
                node.deleted_values.insert(norm_val);
            }
            Self::DeleteKey { key } => {
                let norm_key = normalize_key(key);
                tombstone_descendants(data, &norm_key);
                let node = data.keys.entry(norm_key).or_default();
                node.is_tombstone = true;
                node.values.clear();
                node.deleted_values.clear();
            }
            Self::DeleteTree { key } => {
                tombstone_descendants(data, &normalize_key(key));
                let norm_key = materialize_chain(data, key);
                let node = data
                    .keys
                    .get_mut(&norm_key)
                    .expect("invariant: materialize_chain leaves the key present and live");
                node.values.clear();
                node.deleted_values.clear();
                node.host_values_masked = true;
                node.host_subkeys_masked = true;
            }
        }
    }
}

/// The records read from a journal.
#[derive(Debug, Default)]
pub struct JournalRecords {
    pub ops: Vec<RegistryOp>,
    /// How many bytes they take.
    pub length: u64,
}

impl JournalRecords {
    /// Reads every complete record. `on_damaged` is told the place of each one that cannot be
    /// understood, which is left out.
    pub fn read(
        journal: &mut impl BufRead,
        mut on_damaged: impl FnMut(u64, serde_json::Error),
    ) -> io::Result<Self> {
        let mut records = Self::default();
        let mut record = Vec::new();
        loop {
            record.clear();
            journal.read_until(b'\n', &mut record)?;
            // Only a terminated record is complete. An unterminated tail is one another process
            // is still writing, so it is left to be read whole next time.
            if record.last() != Some(&b'\n') {
                return Ok(records);
            }
            match serde_json::from_slice(&record) {
                Ok(op) => records.ops.push(op),
                Err(_) if record.trim_ascii().is_empty() => {}
                Err(error) => on_damaged(records.length, error),
            }
            records.length += record.len() as u64;
        }
    }
}

impl FromIterator<RegistryOp> for VirtualRegistryData {
    fn from_iter<T: IntoIterator<Item = RegistryOp>>(ops: T) -> Self {
        let mut data = Self::default();
        for op in ops {
            op.apply(&mut data);
        }
        data
    }
}
