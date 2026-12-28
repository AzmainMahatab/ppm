# ADR-015: Profiles Share Programs, Not State

**Status**: Accepted

## Context

A portable root had one user profile (`Home/`) and one set of saved state (`.ppm/system/`). Two sets of
sign-ins or settings, such as work and personal, needed two roots, and every application twice.

## Decision

- Programs are installed once under `Apps/`. Everything an application saves belongs to a profile, in
  `Profiles/<id>/Home/` and `Profiles/<id>/system/`.
- `.ppm/profiles.json` defines the profiles and the applications each one uses. `apps.json` and the catalog
  stay a list of what can be installed and know nothing of profiles.
- `ppm run` tells the engine its profile through `PPM_PROFILE_DIR`. An engine that is not told refuses to
  load, and the process does not start: any profile chosen in its place could show one profile's sign-ins
  to another.
- Applications start some children with an environment of their own making, as Chromium's sandbox does.
  The engine adds its variables where they are missing from a child's environment, and never changes ones
  that are there, so that a program which starts `ppm` for another profile can.
- Which profile a process runs in is told by a kernel object its engine creates, named after the root, the
  profile and the process. All profiles run the same files, so the program's path does not tell.
- An entry without `executable` is a runtime. It cannot be started or listed in a profile, and comes along
  with the applications that depend on it.
- `global_env` reaches an application only where its profile uses the entry, itself or through a
  dependency.
- A root from before profiles is moved into its default profile by renaming the two folders, the first time
  this `ppm` starts, installs or removes an application in it, or `ppm init` runs. `.ppm/system` goes last,
  because it is what tells such a root: an interrupted move is taken up again.

## Alternatives

- **A copy of the applications in each profile.** It would allow different versions, at several hundred
  megabytes for each browser or editor and an update for each copy.
- **Read a process's environment to learn its profile.** Windows documents no way to, and the layout differs
  between x86, x64 and ARM64 processes.
- **A file per running process.** It stays behind after a crash or a pulled-out drive.
- **Let the engine fall back to the default profile.** A child that lost its variables would work, on the
  wrong data.
- **Keep the old folders as the default profile.** It saves the move, and leaves two layouts to support.

## Consequences

- A root that was moved cannot go back to an older `ppm`: that one sets up empty folders in the old places.
  Files in both places are reported and never merged.
- WebView2's data folder is set by `ppm` for each profile, over what a catalog entry says.
