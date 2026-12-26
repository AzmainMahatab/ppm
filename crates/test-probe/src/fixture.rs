//! The body the fixture applications share. Each is an ordinary small program of one kind (windowed,
//! demanding administrator rights) that reports how it was started.

use std::path::Path;
use std::process::Command;

use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;
use windows_sys::core::w;

/// Proves that the application's own exit code reached the caller: no failure of `ppm` ends with it.
const EXIT_CODE: i32 = 7;

/// Has the fixture start the program named next, with the remaining arguments, and wait for it.
const START: &str = "--start";

/// Writes the report to `<program name>.txt` in the user profile, as a windowed program has no
/// console to print it to, and ends the process.
pub(crate) fn run() -> ! {
    let program = std::env::current_exe().expect("the fixture's own path");
    let profile = std::env::var_os("USERPROFILE").expect("USERPROFILE");
    let arguments: Vec<String> = std::env::args().skip(1).collect();

    // SAFETY: takes no arguments and only reads this process's token.
    let administrator = unsafe { IsUserAnAdmin() } != 0;
    let report = format!(
        "administrator={administrator} engine={} arguments={}",
        has_engine(),
        arguments.join("|")
    );
    let name = program.file_stem().expect("the fixture's file name");
    std::fs::write(Path::new(&profile).join(name).with_extension("txt"), report).expect("write the report");

    if let [flag, child, rest @ ..] = arguments.as_slice()
        && flag == START
    {
        let status = Command::new(child).args(rest).status().expect("start the child");
        std::process::exit(status.code().expect("the child's exit code"));
    }
    std::process::exit(EXIT_CODE)
}

fn has_engine() -> bool {
    [w!("redirector64.dll"), w!("redirector32.dll")]
        .into_iter()
        // SAFETY: the names are NUL-terminated; the call only looks a loaded module up.
        .any(|engine| !unsafe { GetModuleHandleW(engine) }.is_null())
}
