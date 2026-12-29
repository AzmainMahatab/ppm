# ADR-019: Locks While a Process Ends

**Status**: Accepted

## Context

When an application ends, Windows stops all its threads but one, wherever they are, and then lets
every library clean up on the thread that is left. COM closes its registry keys there, which calls
the engine's hook. If one of the stopped threads was in the engine, the lock it held is never
released. The locks of `parking_lot` and `std` wait for it forever, so the application's window is
gone but its process stays, and so does whatever waits for it (S10).

Windows has the same problem with its own critical sections. It ends the process when it finds one
held at that point.

## Decision

* All locks and lazily made values of the engine come from `crates/redirector/src/locks.rs`. A held
  lock found while the process ends makes the engine end the process, as Windows does.
* The engine hooks `RtlExitUserProcess`, which every orderly end goes through, to know the
  application's exit code. The process ends with that code, also when the engine ends it.
* Closing a registry key while the process ends takes no lock, because what the engine keeps about
  the key no longer matters. This is by far the most common call at that point.

## Alternatives

| Alternative | Why not |
|---|---|
| Send every call to Windows while the process ends | A library that saves a setting there would write it to the PC's registry. |
| Go on without the lock | Its owner may have been stopped halfway through a change. |
| Wait until no thread is in the engine before the others are stopped | A thread in the engine can itself wait for the loader's lock, which the thread that ends the process may hold. |
| `SRWLOCK` | Would need the engine's own wrapper too, and what happens to a held one is left to Windows, with the exit code. |

## Consequences

* When the engine ends the process, libraries that were not cleaned up yet are skipped. This
  needs a thread stopped inside the engine and a later call that needs the same lock.
* `parking_lot` is no longer used: it keeps the threads that wait in a table shared by all its locks,
  with locks of its own that a stopped thread can hold.
* The engine logs nothing while the process ends. The thread that writes the file has been stopped, and
  the formatter panics once its thread-local storage is destroyed.
* New engine code must not use the locks of `std` directly.
