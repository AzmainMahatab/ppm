//! Shared loud-failure JSON persistence for the virtual state stores.
//!
//! # Why not `unwrap_or_default`
//! These files are the durable state of two isolation boundaries: a serialization or
//! write failure that silently skipped persistence would leave the in-memory view and
//! the on-disk hive diverging without a trace, and a corrupt file silently wiping all
//! virtual state on load is indistinguishable from a fresh sandbox. A corrupt file is
//! therefore logged; a file that cannot be read or written is an error of the call.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Reads the state at `path`; a file that does not exist yet is the empty state.
///
/// # Errors
/// The file exists and cannot be read. Its content is unknown, so it must not be written over.
pub(crate) fn load_state<T: Default + DeserializeOwned>(path: &Path, label: &str) -> io::Result<T> {
    let content = match fs::read(path) {
        Ok(content) => content,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(e),
    };
    Ok(serde_json::from_slice(&content).unwrap_or_else(|e| {
        tracing::error!(
            "{label} state file '{}' is corrupt ({e}); starting from empty state",
            path.display()
        );
        T::default()
    }))
}

static PERSIST_SEQ: AtomicU64 = AtomicU64::new(0);

/// Replaces the state at `path` in one step.
pub(crate) fn persist_state<T: Serialize>(path: &Path, state: &T, label: &str) -> io::Result<()> {
    let json_str = serde_json::to_string_pretty(state)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    // Why a unique temp + rename: several hook threads and several processes of the app
    // persist concurrently. A shared temp name would let one writer tear another's temp
    // between write and rename; unique temps make every rename source a complete file,
    // and the final rename (MoveFileEx REPLACE_EXISTING) is atomic, so a concurrent
    // reader never observes a truncated state file.
    let seq = PERSIST_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp = path.with_file_name(format!(
        "{}.{}.{}.tmp",
        path.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| label.to_string()),
        std::process::id(),
        seq
    ));

    let write_result = fs::write(&temp, &json_str).and_then(|()| fs::rename(&temp, path));
    if write_result.is_err() {
        // Best-effort cleanup of the orphaned temp; a leftover is harmless but noisy.
        if let Err(cleanup_err) = fs::remove_file(&temp)
            && cleanup_err.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                "Failed to remove orphaned temp file '{}': {cleanup_err}",
                temp.display()
            );
        }
    }
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_state_is_atomic_and_leaves_no_temp_residue() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let state_path = temp_dir.path().join("state.json");

        persist_state(&state_path, &serde_json::json!({ "v": 1 }), "test").expect("first write");
        persist_state(&state_path, &serde_json::json!({ "v": 2 }), "test").expect("second write");

        let content = std::fs::read_to_string(&state_path).expect("state file must exist");
        let parsed = serde_json::from_str::<serde_json::Value>(&content).expect("state must be valid JSON");
        assert_eq!(parsed["v"], 2);

        // The rename consumes every temp: only the final state file remains.
        let leftovers: Vec<String> = std::fs::read_dir(temp_dir.path())
            .expect("tempdir readable")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec!["state.json".to_string()]);
    }
}
