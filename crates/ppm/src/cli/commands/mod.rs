pub(crate) mod check;
pub(crate) mod clean;
pub(crate) mod init;
pub(crate) mod install;
pub(crate) mod link;
pub(crate) mod list;
pub(crate) mod run;
pub(crate) mod schema;
pub(crate) mod uninstall;
pub(crate) mod update;
pub(crate) mod validate;

use ppm::core::app_list::WithheldReason;

/// A table's status for an application that cannot be installed or updated.
fn withheld_status(reason: &WithheldReason) -> String {
    match reason {
        WithheldReason::NoLongerOffered => "NO LONGER OFFERED".to_string(),
        WithheldReason::NeedsNewerPpm(Some(version)) => format!("NEEDS PPM {version}"),
        WithheldReason::NeedsNewerPpm(None) => "NEEDS A NEWER PPM".to_string(),
    }
}
