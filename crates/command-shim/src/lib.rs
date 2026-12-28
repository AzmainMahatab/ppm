//! The table `ppm` writes for the shims of a profile, and each shim reads.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// The table's file, in the folder of the shims.
pub const TABLE_FILE: &str = "commands.json";

/// What each command does, by its name in lower case.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandTable(pub BTreeMap<String, Action>);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// Starts `program` with `env` added to the caller's variables.
    Start {
        program: PathBuf,
        env: BTreeMap<String, String>,
    },
    /// Fails and gives this reason.
    Refuse(String),
}
