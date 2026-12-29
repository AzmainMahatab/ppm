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
    /// Starts `program` with `arguments`, where [`TARGET`] stands for the link or path.
    Start {
        program: PathBuf,
        arguments: Vec<String>,
    },
    /// The program the PC's user chose.
    Host,
    /// Nothing opens it, for this reason.
    Refuse(String),
}

/// Stands in an argument for the link, or the full path of the file, that is opened.
pub const TARGET: &str = "{target}";

/// The part of a command line that opens `target` with `arguments`. The target stays inside its one
/// argument, whatever it holds.
pub fn opening(arguments: &[String], target: &str) -> String {
    arguments
        .iter()
        .map(|argument| match argument.contains(TARGET) {
            // Quoted even where it needs no quotes, as in what applications register: "%1"
            true => quoted(&argument.replace(TARGET, target)),
            false => as_argument(argument),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `text` as one argument of a command line, in quotes where it needs them.
pub fn as_argument(text: &str) -> String {
    match text.is_empty() || text.contains([' ', '\t', '"']) {
        true => quoted(text),
        false => text.to_string(),
    }
}

/// `text` in quotes, by the rules of CommandLineToArgvW: a `\` counts as itself unless a quote
/// follows.
fn quoted(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    let mut backslashes = 0;
    for c in text.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                quoted.extend(std::iter::repeat_n('\\', backslashes + 1));
                backslashes = 0;
            }
            _ => backslashes = 0,
        }
        quoted.push(c);
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes));
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_stays_inside_its_argument() {
        let arguments = ["--open-url", "a b", "--url={target}"].map(String::from);
        for (target, expected) in [
            ("https://a/", r#"--open-url "a b" "--url=https://a/""#),
            (r"C:\a b\", r#"--open-url "a b" "--url=C:\a b\\""#),
            (r#"a:\" --x"#, r#"--open-url "a b" "--url=a:\\\" --x""#),
            ("a:{target}", r#"--open-url "a b" "--url=a:{target}""#),
        ] {
            assert_eq!(opening(&arguments, target), expected);
        }
    }

    #[test]
    fn arguments_are_quoted_where_they_need_it() {
        for (text, expected) in [
            ("", r#""""#),
            (r"C:\a\", r"C:\a\"),
            ("a b", r#""a b""#),
            (r"a b\", r#""a b\\""#),
            (r#"a\"b"#, r#""a\\\"b""#),
        ] {
            assert_eq!(as_argument(text), expected);
        }
    }
}
