# ADR-017: The Commands of a Profile Are Small Programs on `PATH`

**Status**: Accepted.

## Context

An application finds another one by its command: an editor runs `git`, a shell runs `gh`. The applications of a
profile should find each other this way, only those of their own profile, and the user can choose who answers
or turn a command off (`provides` and `use`, SPEC 2.3).

## Decision

For each command an application of the profile answers, `ppm` places a copy of one small program,
`crates/command-shim`, as `Profiles/<id>/system/bin/<command>.exe`. That folder comes first on `PATH`. The
program looks itself up by its name in `commands.json` beside it, and starts the chosen program or gives the
reason why not, with exit code 127.

- **It stands in for the program**: the command line goes on unchanged, as do input, output, the window's
  settings and the exit code. If it is ended, the program ends too; what the program started itself does not.
- **It marks the started process as the other application**: `PPM_APP_NAME` and the variables of that
  application's `env` are set, everything else is the caller's.
- **A windowed program gets a copy marked as windowed**, so that no console window appears for it.
- **Files are written only when they differ**, because applications of the profile may be using them.

## Alternatives

- **The applications' own folders on `PATH`.** Every program and DLL in them would be found as well, and Windows
  would load some of those DLLs into other applications. Nothing could be turned off.
- **Batch files.** Programs that start others with `CreateProcess` do not find them, and `cmd.exe` would run
  parts of some arguments as commands.
- **Links to the programs.** The started program would look for its own files beside the link.
- **Changing the path in the engine's `CreateProcess` hooks.** A program that looks for the file first, as
  PowerShell does, would not find it.

## Consequences

- One more process runs for as long as the command does. Starting Git 2.56.1 took 200 ms instead of 179 ms.
- Only `.exe` files can be commands. A batch file would get its arguments by the rules of an `.exe`.
- `CreateProcess` with a bare name looks in the caller's folder and in `System32` before `PATH`. There Windows'
  own `curl` or `tar` wins over the profile's. Shells follow `PATH`.
- A program that looks in a fixed folder first does not ask for the command. VS Code takes the Git in
  `C:\Program Files\Git` when there is one.
- The end-to-end test `applications_find_the_commands_of_their_own_profile` holds this contract.
