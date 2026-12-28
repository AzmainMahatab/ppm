//! Win32 isolation verification probe.
//!
//! Each module in `suites/` verifies one isolation boundary contract live, under
//! full redirector injection. Exit codes 1-6 identify the failing suite.

mod open;
mod single_instance;
mod suites;
mod support;

use std::env;

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.iter().any(|a| a == "--child") {
        println!("[CHILD] Running inside spawned child process!");
        // Verify child also has isolated environment
        if let Err(e) = suites::shell::run() {
            eprintln!("[CHILD ERROR] {e}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if let [_, option, file, rest @ ..] = args.as_slice()
        && option == "--note"
    {
        match open::note(file, rest) {
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!("[FAIL] cannot write '{file}': {error}");
                std::process::exit(1);
            }
        }
    }

    if let [_, option, function, target] = args.as_slice()
        && option == "--open"
    {
        println!("[OPENED] {:?}", open::open(function, target));
        std::process::exit(0);
    }

    if let [_, option, target] = args.as_slice()
        && option == "--who-opens"
    {
        println!("[OPENS] {:?}", open::command_of(target));
        std::process::exit(0);
    }

    // Before the others, because what follows are arguments of the other program.
    if let [_, option, program, rest @ ..] = args.as_slice()
        && option == "--run"
    {
        match std::process::Command::new(program).args(rest).status() {
            Ok(status) => std::process::exit(status.code().unwrap_or(1)),
            Err(error) => {
                eprintln!("[NOT STARTED] {program}: {error}");
                std::process::exit(1);
            }
        }
    }

    if args.iter().any(|a| a == "--echo-args") {
        println!("[ARGS_ECHO] {:?}", &args[1..]);
        match env::current_dir() {
            Ok(folder) => println!("[STARTED_IN] {}", folder.display()),
            Err(error) => {
                eprintln!("[FAIL] the folder it was started in: {error}");
                std::process::exit(1);
            }
        }
        std::process::exit(0);
    }

    if let [_, option, message] = args.as_slice()
        && option == "--once"
    {
        if let Err(error) = single_instance::run(message) {
            eprintln!("[FAIL] an application that runs once: {error}");
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("[PROBE_HELP] Custom test probe help output");
        std::process::exit(0);
    }

    println!("=== PPM Isolation Test Probe ===");
    if let Err(e) = suites::registry::run() {
        eprintln!("[FAIL] {e}");
        std::process::exit(1);
    }
    if let Err(e) = suites::shell::run() {
        eprintln!("[FAIL] {e}");
        std::process::exit(2);
    }
    if let Err(e) = suites::credentials::run() {
        eprintln!("[FAIL] {e}");
        std::process::exit(3);
    }
    if let Err(e) = suites::injection::run() {
        eprintln!("[FAIL] {e}");
        std::process::exit(4);
    }
    if let Err(e) = suites::identity::run() {
        eprintln!("[FAIL] {e}");
        std::process::exit(5);
    }
    if let Err(e) = suites::startup::run() {
        eprintln!("[FAIL] {e}");
        std::process::exit(6);
    }

    println!("=== ALL 6 BOUNDARY SUITES PASSED SUCCESSFULLY! ===");
    std::process::exit(0);
}
