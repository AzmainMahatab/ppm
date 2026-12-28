//! What `ppm` writes for the shims and the engine of a profile: who answers a command, and who opens a
//! link or file.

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

/// The file of the [`OpenTable`], in the folder of the shims that open something.
pub const OPEN_TABLE_FILE: &str = "opens.json";

/// Who opens which links and files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenTable {
    /// By URL scheme (`https`) or file extension (`.pdf`), in lower case.
    pub targets: BTreeMap<String, Handler>,
    /// Whether everything else is opened only by what Windows itself brings.
    pub is_strict: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Handler {
    /// Starts `program` with `arguments`, already quoted, and then the link or path.
    Start { program: PathBuf, arguments: String },
    /// The program the PC's user chose.
    Host,
    /// Nothing opens it, for this reason.
    Refuse(String),
}
