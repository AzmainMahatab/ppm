# ADR-004: Reject the Kernel-Object & Window-Discovery Boundary

**Status**: Rejected for inclusion (exploration preserved in history). [ADR-016](016-single-instance-names-per-profile.md)
takes up mutexes and the pipes named after them, on evidence from Microsoft Teams.

## Context

A fifth interception boundary was explored: namespacing kernel synchronization
objects (mutexes/events/semaphores/file mappings) into per-deployment `Local\`
names, renaming named pipes, filtering window discovery (`FindWindowW`,
`EnumWindows`), dropping cross-window `WM_COPYDATA` payloads, and blocking focus
hijacking. The exploration covered 33 Win32 detours and was fully implemented and
e2e-tested.

## Decision

**Not included in the engine.** The boundary defends against a failure class
(single-instance mutexes and fixed-name IPC colliding between a portable
deployment and a host-installed copy) that no exercised application exhibited.
Notably, Chromium/Electron applications derive their singleton names from the
user-data-dir path — which the shell-path boundary already redirects — so the
largest application family self-resolves without this boundary.

33 speculative detours on an unproven premise do not justify the surface area.

## Consequences

* The complete implementation, including its test suite, is preserved in history at commit
  `96554ad` (`crates/redirector/src/sync/`), removed again by `700c9c0`.
* Resurrection is gated on evidence, per [ADR-005](005-e2e-probe-as-scope-arbiter.md):
  the live e2e probe must demonstrate a contract gap first.
* Consequence for the taskbar monitor: with no window-discovery hooks present,
  the scoped shell-query exemption guard becomes moot and was removed.

## What the exploration learned

Findings from the August 2026 exploration, for whoever resurrects the boundary. They come from
its notes and were not re-run since.

* **The collision was reported once.** The notes describe a Tauri application whose portable copy
  exited and brought the running host copy to the front: its single-instance check found the host's
  named mutex, then its pipe, then its window (`FindWindowW`), and handed over with `WM_COPYDATA`.
  They do not name the build or keep a capture, so this is a lead for the probe ADR-005 asks for,
  not the evidence itself.
* **Never rename a pipe that an uninjected child opens.** Chromium's sandboxed workers run without
  the engine. Renaming the parent's `mojo.*` pipe left the child unable to find it and the parent
  waiting forever in `WaitOnAddress`; `crashpad*` and PID-prefixed pipes need the same exemption.
* **Never drop registered window messages (`0xC000`-`0xFFFF`).** COM, OLE, IME and WebView2
  coordinate through them, and so does `TaskbarButtonCreated`, without which the badge disappears.
  Only `WM_COPYDATA` to foreign windows was safe to drop.
* **Exempt the shell's own windows from discovery filtering** (`Shell_TrayWnd`,
  `Shell_SecondaryTrayWnd`, `Progman`, `WorkerW`, `#32768`). `ITaskbarList3::SetOverlayIcon` looks up
  the taskbar with `FindWindowW` and fails with `0x80004005` when it is hidden.
