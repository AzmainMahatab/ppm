//! Append-only durability for the virtual registry hive.
//!
//! # Why a journal replaced the snapshot file
//! Every `RegSetValueExW` used to serialize the *entire* hive to pretty-printed JSON and rename
//! it over `registry.json`. Two defects followed from that shape:
//!
//! * **Cost.** Writing n values cost O(n) full serializations - quadratic in the hive size, paid
//!   inside a detour hook, on whatever medium the deployment sits on.
//! * **Lost updates across processes.** Each injected process holds its own copy of the hive and
//!   rewrote the whole file from it. An Electron application runs a dozen injected processes, so
//!   process B's rewrite silently dropped every key process A had written. The atomic
//!   temp-and-rename made each rewrite indivisible; it could not make one process's snapshot
//!   include another's data.
//!
//! Appending one line per mutation fixes both: a write is O(1) and touches only its own bytes,
//! and no writer can erase another's ops because no writer rewrites the file. Rust opens append
//! handles with `FILE_APPEND_DATA` and without `FILE_WRITE_DATA`, which is exactly the Windows
//! mode whose writes are atomic with respect to the end of file, so concurrent appenders
//! interleave whole lines rather than corrupting each other.
//!
//! # Coherence contract
//! A process adopts other processes' ops before it records or reads anything, so what one process
//! wrote is what the next read of any other returns. A counter in shared memory tells whether
//! there are any, so a read with nothing to adopt costs no file access.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::file_lock::FileLock;
use crate::registry::change_counter::ChangeCounter;
use crate::registry::store::{SerializedKey, VirtualRegistryData};

// Intention: Compact once the journal is several times larger than the snapshot it collapses to.
// Why: At 4x, at least three quarters of the file is ops that a later op already superseded, so
//      replay cost is dominated by history the snapshot already captures. Below that ratio the
//      rewrite costs more than the replay it saves. The trigger is derived from the data, not
//      from a chosen file size, so it scales with the hive instead of with a guess.
const COMPACTION_SIZE_RATIO: u64 = 4;

// Intention: Never rewrite a journal this small.
// Why: One NTFS cluster. Below a single cluster the file occupies the same disk either way, so
//      compaction buys nothing.
const COMPACTION_FLOOR_BYTES: u64 = 4096;

/// One durable mutation of the virtual registry.
///
/// Keys and value names are stored already normalized: the journal is the store's own log, not
/// an external interface, so replay must reproduce exactly what the live mutation produced.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum RegistryOp {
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

/// The ops a journal read yielded.
#[derive(Default)]
pub(crate) struct JournalRead {
    /// Set when the journal was compacted or replaced while this process held an offset into it,
    /// so the hive must be discarded before applying `ops`.
    reset_first: bool,
    ops: Vec<RegistryOp>,
}

impl JournalRead {
    pub(crate) fn apply_to(self, data: &mut VirtualRegistryData) {
        if self.reset_first {
            *data = VirtualRegistryData::default();
        }
        for op in self.ops {
            op.apply(data);
        }
    }
}

pub(crate) struct Journal {
    path: PathBuf,
    lock: FileLock,
    /// None where the lock file cannot be written: there is then no change to be told about.
    changes: Option<Arc<ChangeCounter>>,
    /// How far into the journal this process has already replayed.
    replayed_to: u64,
    /// The compaction `replayed_to` is a position in.
    epoch: u64,
}

impl Journal {
    /// Opens the journal for `snapshot_path`'s hive, migrating a legacy snapshot file if that is
    /// all that exists.
    pub(crate) fn open(snapshot_path: &Path) -> Self {
        let path = journal_path_for(snapshot_path);
        let lock = FileLock::open(&path.with_extension("lock"));
        let changes = lock.file().and_then(|file| match ChangeCounter::map(file) {
            Ok(changes) => Some(Arc::new(changes)),
            Err(e) => {
                tracing::error!(
                    "Registry change counter could not be mapped ({e}); other processes' writes are seen late"
                );
                None
            }
        });
        let mut journal = Self {
            lock,
            changes,
            path,
            replayed_to: 0,
            epoch: 0,
        };
        journal.migrate_legacy_snapshot(snapshot_path);
        journal
    }

    /// What tells whether other processes have appended since the last replay.
    pub(super) fn changes(&self) -> Option<Arc<ChangeCounter>> {
        self.changes.clone()
    }

    /// Converts a pre-journal `registry.json` into the journal's first snapshot line.
    ///
    /// # Why migrate instead of starting empty
    /// The snapshot file is a user's accumulated virtual registry. Silently starting from an
    /// empty hive because the on-disk format changed is exactly the "corrupt file wipes all
    /// state" failure the persistence layer was written to avoid.
    fn migrate_legacy_snapshot(&mut self, snapshot_path: &Path) {
        if self.path.exists() || !snapshot_path.is_file() {
            return;
        }

        let legacy = match crate::persist::load_state::<VirtualRegistryData>(snapshot_path, "registry") {
            Ok(legacy) => legacy,
            Err(e) => {
                tracing::error!(
                    "Registry journal: the legacy snapshot '{}' could not be read ({e}); it is not migrated",
                    snapshot_path.display()
                );
                return;
            }
        };
        if legacy.keys.is_empty() {
            return;
        }

        let key_count = legacy.keys.len();
        self.append(&RegistryOp::Snapshot { keys: legacy.keys });
        tracing::info!(
            "Registry journal: migrated {key_count} keys from the legacy snapshot '{}'",
            snapshot_path.display()
        );
    }

    /// Reads every op appended since the last call.
    pub(crate) fn read_new_ops(&mut self) -> JournalRead {
        let _shared = self.lock.shared();
        self.read_locked()
    }

    fn read_locked(&mut self) -> JournalRead {
        let count = self.changes.as_ref().map(|changes| changes.current());
        match self.try_read() {
            Ok(read) => {
                if let (Some(changes), Some(count)) = (&self.changes, count) {
                    changes.replayed(count);
                }
                read
            }
            Err(e) => {
                tracing::error!(
                    "Registry journal '{}' could not be read ({e}); keeping the in-memory hive",
                    self.path.display()
                );
                JournalRead::default()
            }
        }
    }

    fn try_read(&mut self) -> io::Result<JournalRead> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            // No journal yet: nothing has ever been written, which is not a failure.
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(JournalRead::default()),
            Err(e) => return Err(e),
        };
        let length = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        let epoch = read_epoch(&mut reader)?;

        // After a compaction the read position means nothing against the new content. The length
        // is compared too, for a journal deleted and started again, which has no epoch.
        let reset_first = epoch != self.epoch || length < self.replayed_to;
        let start = if reset_first { 0 } else { self.replayed_to };
        reader.seek(SeekFrom::Start(start))?;

        let mut ops = Vec::new();
        let mut consumed = start;
        let mut record = Vec::new();
        loop {
            record.clear();
            reader.read_until(b'\n', &mut record)?;
            // Only a terminated record is complete. An unterminated tail is one another process
            // is still writing, so it is left to be read whole next time.
            if record.last() != Some(&b'\n') {
                break;
            }
            match serde_json::from_slice::<RegistryOp>(&record) {
                Ok(op) => ops.push(op),
                Err(_) if record.trim_ascii().is_empty() => {}
                Err(e) => tracing::error!(
                    "Registry journal '{}' holds an unparseable record at byte {consumed} ({e}); it is skipped",
                    self.path.display()
                ),
            }
            consumed += record.len() as u64;
        }

        // Moved only once the whole read succeeded, so a failed one is repeated in full.
        self.replayed_to = consumed;
        self.epoch = epoch;
        Ok(JournalRead { reset_first, ops })
    }

    /// Appends one op as a single line.
    ///
    /// # Why the read position does not move
    /// Another process may append between this process's last read and this write, so where the
    /// line lands is unknown. Counting it as already read moved the position into the middle of
    /// the other process's record, which was then lost to this one. The op is read back instead:
    /// replaying it is harmless, and applying every op in file order is what makes all processes
    /// agree on the result.
    pub(crate) fn append(&mut self, op: &RegistryOp) {
        let mut line = match serde_json::to_string(op) {
            Ok(line) => line,
            Err(e) => {
                tracing::error!("Failed to serialize a registry op ({e}); the mutation is not durable");
                return;
            }
        };
        line.push('\n');

        if let Some(parent) = self.path.parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            tracing::error!(
                "Failed to create the directory for registry journal '{}': {e}",
                self.path.display()
            );
            return;
        }

        let _shared = self.lock.shared();
        // One `write_all` of one line: append handles make that atomic with respect to the end
        // of file, so concurrent writers interleave whole records.
        match OpenOptions::new().append(true).create(true).open(&self.path) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(line.as_bytes()) {
                    tracing::error!(
                        "Failed to append to registry journal '{}': {e}",
                        self.path.display()
                    );
                } else if let Some(changes) = &self.changes {
                    changes.announce();
                }
            }
            Err(e) => tracing::error!(
                "Failed to open registry journal '{}' for append: {e}",
                self.path.display()
            ),
        }
    }

    /// Collapses the journal to a single snapshot line when it has accumulated enough superseded
    /// history to be worth rewriting. `data` is the hive replayed so far; it is brought up to date
    /// first.
    ///
    /// # Why the last records are read under the exclusive lock
    /// Another process may append between this process's last read and the rewrite. A snapshot
    /// taken before that record would erase it.
    ///
    /// # Why a busy journal is left alone
    /// Compaction is never urgent: the journal is simply compacted on a later attach.
    pub(crate) fn compact_if_worthwhile(&mut self, data: &mut VirtualRegistryData) {
        let Some(_exclusive) = self.lock.try_exclusive() else {
            return;
        };
        self.read_locked().apply_to(data);

        let journal_len = self.replayed_to;
        if journal_len < COMPACTION_FLOOR_BYTES {
            return;
        }
        let epoch = self.epoch + 1;
        let compacted = match compacted_journal(epoch, data) {
            Ok(compacted) => compacted,
            Err(e) => {
                tracing::error!(
                    "Failed to serialize the registry snapshot ({e}); the journal is kept as it is"
                );
                return;
            }
        };
        if journal_len < compacted.len() as u64 * COMPACTION_SIZE_RATIO {
            return;
        }

        match replace_file(&self.path, &compacted) {
            Ok(()) => {
                self.replayed_to = compacted.len() as u64;
                self.epoch = epoch;
                tracing::info!(
                    "Registry journal compacted from {journal_len} to {} bytes",
                    compacted.len()
                );
            }
            Err(e) => tracing::error!(
                "Failed to compact registry journal '{}': {e}",
                self.path.display()
            ),
        }
    }
}

/// The compacted form of a hive: its epoch, then its snapshot, one record per line.
fn compacted_journal(epoch: u64, data: &VirtualRegistryData) -> serde_json::Result<Vec<u8>> {
    let mut compacted = Vec::new();
    for record in [
        RegistryOp::Epoch { number: epoch },
        RegistryOp::Snapshot {
            keys: data.keys.clone(),
        },
    ] {
        serde_json::to_writer(&mut compacted, &record)?;
        compacted.push(b'\n');
    }
    Ok(compacted)
}

/// Replaces the content of `path` in one step.
///
/// Why: a journal emptied and then rewritten is a lost registry if the process ends or the drive
/// is pulled in between. Until the rename the old journal is intact; after it the new one is.
fn replace_file(path: &Path, content: &[u8]) -> io::Result<()> {
    let replacement = path.with_extension("jsonl.new");
    let mut file = File::create(&replacement)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&replacement, path)
}

/// How often the journal starting at `reader` has been compacted: the number in its first record,
/// or zero for one that never was.
fn read_epoch(reader: &mut BufReader<File>) -> io::Result<u64> {
    // Why a bound: the first record of a journal that was never compacted can be a snapshot of
    // any size. An epoch record is `{"op":"epoch","number":…}`, 24 bytes and at most 20 digits.
    const LONGEST_EPOCH_RECORD: u64 = 64;

    let mut first = Vec::new();
    reader.take(LONGEST_EPOCH_RECORD).read_until(b'\n', &mut first)?;
    Ok(match serde_json::from_slice(&first) {
        Ok(RegistryOp::Epoch { number }) => number,
        _ => 0,
    })
}

/// The journal that accompanies a hive snapshot path: `registry.json` -> `registry.jsonl`.
fn journal_path_for(snapshot_path: &Path) -> PathBuf {
    snapshot_path.with_extension("jsonl")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot_with(key: &str) -> HashMap<String, SerializedKey> {
        HashMap::from([(key.to_string(), SerializedKey::default())])
    }

    #[test]
    fn the_journal_sits_beside_the_hive_it_records() {
        assert_eq!(
            journal_path_for(Path::new(r"C:\root\.ppm\system\registry.json")),
            PathBuf::from(r"C:\root\.ppm\system\registry.jsonl")
        );
    }

    #[test]
    fn appended_ops_are_read_back_once_each() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut journal = Journal::open(&dir.path().join("registry.json"));

        journal.append(&RegistryOp::CreateKey {
            key: "HKCU\\A".to_string(),
        });
        journal.append(&RegistryOp::DeleteKey {
            key: "HKCU\\B".to_string(),
        });

        // A second reader - the stand-in for another injected process - sees both.
        let mut reader = Journal::open(&dir.path().join("registry.json"));
        let read = reader.read_new_ops();
        assert!(!read.reset_first);
        assert_eq!(read.ops.len(), 2);
        assert!(reader.read_new_ops().ops.is_empty(), "ops are yielded once");
    }

    /// The defect that motivated the journal: with a whole-file snapshot, the second writer's
    /// rewrite erased the first writer's keys. Appending cannot.
    #[test]
    fn two_writers_on_one_journal_never_lose_each_others_ops() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hive = dir.path().join("registry.json");

        let mut first = Journal::open(&hive);
        let mut second = Journal::open(&hive);

        first.append(&RegistryOp::SetValue {
            key: "HKCU\\FIRST".to_string(),
            name: "v".to_string(),
            val_type: 1,
            data_hex: "00".to_string(),
        });
        second.append(&RegistryOp::SetValue {
            key: "HKCU\\SECOND".to_string(),
            name: "v".to_string(),
            val_type: 1,
            data_hex: "01".to_string(),
        });

        let mut auditor = Journal::open(&hive);
        let ops = auditor.read_new_ops().ops;
        assert_eq!(ops.len(), 2, "both writers' ops must survive");

        let keys: Vec<&str> = ops
            .iter()
            .filter_map(|op| match op {
                RegistryOp::SetValue { key, .. } => Some(key.as_str()),
                _ => None,
            })
            .collect();
        assert!(keys.contains(&"HKCU\\FIRST"));
        assert!(keys.contains(&"HKCU\\SECOND"));
    }

    /// Regression: after an append, the writer skipped as many bytes as it had written, although
    /// another process's record lay there; it then read on from the middle of a record.
    #[test]
    fn a_record_appended_by_another_process_before_ones_own_is_still_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hive = dir.path().join("registry.json");
        let created = |key: &str| RegistryOp::CreateKey { key: key.to_string() };
        let (mut ours, mut theirs) = (Journal::open(&hive), Journal::open(&hive));

        theirs.append(&created("HKCU\\A_LONGER_KEY_OF_ANOTHER_PROCESS"));
        ours.append(&created("HKCU\\OURS"));

        assert_eq!(
            ours.read_new_ops().ops,
            [
                created("HKCU\\A_LONGER_KEY_OF_ANOTHER_PROCESS"),
                created("HKCU\\OURS")
            ]
        );
    }

    #[test]
    fn a_record_still_being_written_is_read_once_it_is_complete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let journal_file = dir.path().join("registry.jsonl");
        let record = b"{\"op\":\"create_key\",\"key\":\"HKCU\\\\A\"}\n";
        std::fs::write(&journal_file, &record[..20]).unwrap();

        let mut journal = Journal::open(&dir.path().join("registry.json"));
        assert!(journal.read_new_ops().ops.is_empty());

        std::fs::write(&journal_file, record).unwrap();
        assert_eq!(journal.read_new_ops().ops.len(), 1);
    }

    #[test]
    fn a_legacy_snapshot_file_migrates_into_the_journal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hive = dir.path().join("registry.json");
        std::fs::write(
            &hive,
            serde_json::to_vec(&VirtualRegistryData {
                keys: snapshot_with("HKCU\\LEGACY"),
            })
            .unwrap(),
        )
        .unwrap();

        let mut journal = Journal::open(&hive);
        assert!(dir.path().join("registry.jsonl").is_file());

        // Regression: the migrating instance credited itself with having replayed the snapshot
        // it wrote, so the one process that performed the migration was the only one that never
        // applied it - it started from an empty hive while every later process saw the data.
        let migrated = journal.read_new_ops().ops;
        assert!(
            matches!(migrated.as_slice(), [RegistryOp::Snapshot { .. }]),
            "the migrating process must replay the snapshot it just wrote"
        );

        // A fresh reader recovers the same hive from the journal alone.
        let mut reader = Journal::open(&hive);
        let ops = reader.read_new_ops().ops;
        assert!(matches!(ops.as_slice(), [RegistryOp::Snapshot { .. }]));

        // Migration is not repeated once the journal exists.
        let mut again = Journal::open(&hive);
        assert_eq!(again.read_new_ops().ops.len(), 1);
    }

    #[test]
    fn an_unparseable_record_is_skipped_without_losing_the_rest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hive = dir.path().join("registry.json");
        let journal_file = dir.path().join("registry.jsonl");
        std::fs::write(
            &journal_file,
            b"{\"op\":\"create_key\",\"key\":\"HKCU\\\\A\"}\nnot json at all\n{\"op\":\"delete_key\",\"key\":\"HKCU\\\\B\"}\n",
        )
        .unwrap();

        let mut journal = Journal::open(&hive);
        let ops = journal.read_new_ops().ops;

        assert_eq!(ops.len(), 2, "the two valid records must survive the bad one");
    }

    #[test]
    fn compaction_collapses_history_and_readers_recover_from_the_shrink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hive = dir.path().join("registry.json");
        let mut writer = Journal::open(&hive);

        // Enough superseded history to clear the floor and the ratio.
        overwrite_repeatedly(&mut writer, "value");
        let before = std::fs::metadata(dir.path().join("registry.jsonl"))
            .unwrap()
            .len();
        assert!(before > COMPACTION_FLOOR_BYTES);

        // A reader that is up to date before the compaction.
        let mut reader = Journal::open(&hive);
        let _ = reader.read_new_ops();

        writer.compact_if_worthwhile(&mut VirtualRegistryData::default());

        let after = std::fs::metadata(dir.path().join("registry.jsonl"))
            .unwrap()
            .len();
        assert!(after < before, "compaction must shrink the journal");

        // The reader's offset is now past the end; it must be told to start over.
        let read = reader.read_new_ops();
        assert!(read.reset_first, "a shrunken journal must force a full replay");
        assert!(matches!(
            read.ops.as_slice(),
            [RegistryOp::Epoch { number: 1 }, RegistryOp::Snapshot { .. }]
        ));
    }

    fn overwrite_repeatedly(journal: &mut Journal, name: &str) {
        for _ in 0..400 {
            journal.append(&RegistryOp::SetValue {
                key: "HKCU\\HOT".to_string(),
                name: name.to_string(),
                val_type: 1,
                data_hex: "deadbeef".to_string(),
            });
        }
    }

    fn values_read_by(journal: &mut Journal, data: &mut VirtualRegistryData) -> Vec<String> {
        journal.read_new_ops().apply_to(data);
        let mut names = data.keys["HKCU\\HOT"].values.keys().cloned().collect::<Vec<_>>();
        names.sort();
        names
    }

    /// Regression: a compaction was noticed only by the journal being shorter than the read
    /// position, so one that had grown past it again was read on from an arbitrary byte.
    #[test]
    fn a_compaction_is_noticed_after_the_journal_has_grown_again() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hive = dir.path().join("registry.json");
        let (mut writer, mut reader) = (Journal::open(&hive), Journal::open(&hive));
        let mut seen = VirtualRegistryData::default();
        overwrite_repeatedly(&mut writer, "first");
        assert_eq!(values_read_by(&mut reader, &mut seen), ["first"]);
        let position = reader.replayed_to;

        writer.compact_if_worthwhile(&mut VirtualRegistryData::default());
        for name in ["second", "third"] {
            overwrite_repeatedly(&mut writer, name);
        }
        assert!(std::fs::metadata(&writer.path).unwrap().len() > position);

        assert_eq!(
            values_read_by(&mut reader, &mut seen),
            ["first", "second", "third"]
        );
    }

    /// Regression: the snapshot was the hive as this process had last read it, and replaced
    /// whatever another process had appended since.
    #[test]
    fn compaction_keeps_a_record_appended_after_the_last_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hive = dir.path().join("registry.json");
        let (mut ours, mut theirs) = (Journal::open(&hive), Journal::open(&hive));
        overwrite_repeatedly(&mut ours, "ours");
        let mut data = VirtualRegistryData::default();
        ours.read_new_ops().apply_to(&mut data);
        theirs.append(&RegistryOp::SetValue {
            key: "HKCU\\HOT".to_string(),
            name: "theirs".to_string(),
            val_type: 1,
            data_hex: "00".to_string(),
        });

        ours.compact_if_worthwhile(&mut data);

        let mut fresh = Journal::open(&hive);
        assert_eq!(
            values_read_by(&mut fresh, &mut VirtualRegistryData::default()),
            ["ours", "theirs"]
        );
        assert_eq!(fresh.epoch, 1, "the journal must have been compacted");
    }

    /// Regression: compaction opened the journal without sharing it, so a write in that moment
    /// failed and was lost.
    #[test]
    fn a_write_waits_for_a_compaction_and_a_compaction_never_waits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hive = dir.path().join("registry.json");
        let compacting = Journal::open(&hive);
        let exclusive = compacting
            .lock
            .try_exclusive()
            .expect("nobody else uses the journal");

        let (found_busy, wait_for_busy) = std::sync::mpsc::channel();
        let writer_hive = hive.clone();
        let writer = std::thread::spawn(move || {
            let mut journal = Journal::open(&writer_hive);
            found_busy
                .send(journal.lock.try_exclusive().is_none())
                .expect("the test waits for the answer");
            journal.append(&RegistryOp::CreateKey {
                key: "HKCU\\A".to_string(),
            });
        });
        assert_eq!(wait_for_busy.recv(), Ok(true));
        assert!(
            !compacting.path.exists(),
            "nothing is written while the journal is held"
        );
        drop(exclusive);
        writer.join().expect("the writer must finish");

        assert_eq!(Journal::open(&hive).read_new_ops().ops.len(), 1);
    }

    #[test]
    fn a_journal_below_the_floor_is_left_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hive = dir.path().join("registry.json");
        let mut journal = Journal::open(&hive);
        journal.append(&RegistryOp::CreateKey {
            key: "HKCU\\A".to_string(),
        });

        let before = std::fs::metadata(dir.path().join("registry.jsonl"))
            .unwrap()
            .len();
        journal.compact_if_worthwhile(&mut VirtualRegistryData::default());
        let after = std::fs::metadata(dir.path().join("registry.jsonl"))
            .unwrap()
            .len();

        assert_eq!(before, after, "compacting a tiny journal buys nothing");
    }
}
