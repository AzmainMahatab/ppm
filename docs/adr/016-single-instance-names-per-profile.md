# ADR-016: The Names of a Single Instance Carry the Profile

**Status**: Accepted. Takes up a small part of what [ADR-004](004-reject-kernel-object-and-window-discovery-boundary.md)
rejected, on the evidence [ADR-005](005-e2e-probe-as-scope-arbiter.md) asks for.

## Context

Microsoft Teams (26334.1708) ran in one profile and was started in a second one. The second start ended after
1.7 seconds with exit code 0. While Teams runs, the session holds the mutexes `Teams-Tfw-instance` and
`Teams-Tfw-server` and the pipe `\\.\pipe\LOCAL\S-1-5-5-0-<logon>-Teams-Tfw-instance-pipe`: a start that finds
the mutex hands over through the pipe. Nothing in these names depends on a folder, so the other boundaries do
not separate them. A Teams installed on the PC uses the same names.

With only the mutexes separated, both ran, but every client of the pipe reached the Teams started first. A
meeting link opened in one profile would have gone to the account of the other.

Firefox, VS Code and Obsidian have names that depend on their profile folder, and run in two profiles without
this.

## Decision

The engine puts the namespace of [ADR-003](003-root-scoped-appusermodelid-namespace.md) into two kinds of names:

- **A mutex named by a file under `Apps/`** (`CreateMutexW`, `CreateMutexExW`, `OpenMutexW`). Who made the call
  is told by the module of the first caller outside the engine. System libraries name mutexes in the same
  process that they share with the rest of Windows, and those keep their names.
- **A pipe whose name contains the name of such a mutex** (`CreateNamedPipeW`, `WaitNamedPipeW`, `CreateFileW`).

`Global\`, `Local\` and the `LOCAL\` of a pipe stay in front, because Windows gives them a meaning.

## Alternatives

- **Every pipe an application opens.** It would lose the services of the PC it reaches by pipe, such as Docker
  or the SSH agent. Trying the original name when the new one does not exist would bring the collision back.
- **A list of applications or names.** It would have to follow every application and every release.
- **Windows of other instances** (`FindWindowW`, `WM_COPYDATA`), events, semaphores and file mappings. No
  application was found that collides through them; ADR-004 holds for them.
- **The ANSI functions.** No application was found that names its instance through them.

## Consequences

- An application no longer notices a copy of itself installed on the PC, and both run.
- An installer or helper outside `Apps/` that waits for the application's mutex does not see it.
- An application whose pipe is not named after its mutex still shares the pipe between profiles.
- The end-to-end test `an_application_that_runs_once_does_so_in_each_profile` holds this contract, also with
  the mutex taken by a program of the PC.
