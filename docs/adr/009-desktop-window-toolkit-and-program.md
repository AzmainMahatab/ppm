# ADR-009: The Desktop Window's Toolkit and Program

**Status**: Accepted

## Context

`ppm` was a console program only. Starting, adding and updating applications day to day should
work from a window, on x64 and ARM64, from a folder or a USB drive, without anything installed on
the host. That rules out what needs a runtime of its own on the PC, and weighs against what brings
one along: WebView2 alone is larger than most of the catalog.

## Decision

**gpui with GPUI Kit.** The window is drawn by [gpui](https://crates.io/crates/gpui) (Direct3D 11 on
Windows) with the components of [`gpui-kit`](https://crates.io/crates/gpui-kit), which re-exports it.

* Both are Rust, published on crates.io and under Apache-2.0. Their dependencies add one licence to
  those `deny.toml` allows, the permissive Boost Software License 1.0 (`xxhash-rust`), and no
  security advisory.
* The program is one self-contained file. With the project's release profile it
  comes to 22 to 24 MB, beside 11 MB for `ppm.exe`.
* The `ppm` library is linked directly: progress and errors arrive as values, not as console text
  to be parsed.
* GPUI Kit supplies what a home-made layer would get wrong first: text input, keyboard focus,
  menus, dialogs, screen reader roles.

**A second program, `ppm-desktop.exe`.** Windows reads from a program's file whether it gets a
console. A console program opened by a double click shows an empty console window; a window program
started in a terminal returns at once, its output lost and its exit code unread. `ppm.exe` must
stay a console program for the launchers and for scripts, so the window is a program of its own.

**One implementation of the work.** What both programs do (find the root, load the manifest, run an
install cycle, open an application) is the library's. A program brings only its presentation: an
`InstallObserver` for progress and its own log sinks.

## Consequences

* The dependency tree grows by about 500 crates for Windows, all in `ppm-desktop.exe`; `ppm.exe`
  gains none.
* `gpui` is before version 1.0 and GPUI Kit pins an exact version of it, so the two are updated
  together.
* An application started from the window outlives it, and is recognised as running by the folder its
  processes run from, however it was started.
