# ADR-012: Applications Run as an Ordinary User

**Status**: Accepted

## Context

A portable folder is carried to PCs where its user often has no administrator rights, and an
application that has them can change the whole PC. `ppm` left the matter to chance:

- A program whose manifest demands administrator rights did not start from an ordinary `ppm`:
  Windows refuses to create the process with `ERROR_ELEVATION_REQUIRED`.
- From a `ppm` started as administrator, every application ran as administrator. Some then go ways
  of their own: Zoom has Explorer start programs for it (ADR-011), WebView2 a Windows service.
- A child that demands such rights, an updater for example, is started by a Windows service after
  the user agreed. The service starts it without the engine.

## Decision

An application runs as an ordinary user. Its entry can ask for more with `"administrator": true`.

- **A demand for rights is not passed on.** The application's environment carries
  `__COMPAT_LAYER=RunAsInvoker`, which makes Windows start such a program, and any child it starts,
  with the rights of its creator.
- **An elevated `ppm` gives its rights up for the application.** It starts it with a restricted copy
  of its own token: the kind Windows itself makes for an administrator's ordinary programs
  (`LUA_TOKEN`), at medium integrity. The token's owner and default access list are set to the
  user; they name the administrators otherwise, and the application could not open its own pipes.
- **With `"administrator": true`, an ordinary `ppm` has Windows ask the user**, and what Windows then
  starts as administrator is `ppm` itself, which isolates the application as always.
- **A folder that only an administrator can write to is refused** by an elevated `ppm`, because the
  application could not save its state there.

## Alternatives

- **Start the application through Explorer**, the usual way down from administrator rights. It needs
  a running Explorer, and the application loses its console, its standard streams and its exit code.
- **`SaferComputeTokenFromLevel`**, which `runas /trustlevel` uses. The process has no administrator
  rights but Windows reports it as elevated, so applications that ask choose the wrong way.
- **Ask for administrator rights whenever a program demands them.** Many programs demand them for an
  installer's or updater's sake, and on another person's PC the user cannot give them.

## Consequences

- An application that really needs the rights opens, and what needs them fails, until its entry asks
  for them. A program started by its path has no entry and always runs as an ordinary user.
- An application with `"administrator": true` that runs in a console opens a console of its own when
  `ppm` is not elevated: Windows does not connect it to the one `ppm` was started in.
- The environment variable is an established Windows feature, but Microsoft documents only the
  `RunAsInvoker` fix itself, not the variable. An end-to-end test starts a program that demands the
  rights, so a Windows that stops honouring it fails the suite.
- Not covered: an application that itself asks Windows to start a program as administrator (the
  `runas` verb). The program then runs without the engine if the user agrees (roadmap item R56).
