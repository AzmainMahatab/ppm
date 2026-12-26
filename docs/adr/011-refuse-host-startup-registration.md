# ADR-011: An Application Cannot Have Windows Start a Program

**Status**: Accepted

## Context

Windows can start an application by itself: at sign-in, on a schedule, or again after a restart. It
then runs the executable directly, without `ppm`, so the engine is absent. The application opens on
the host's own profile and writes there, and the entry stays on the PC after the drive is gone.

Entries in the registry's `Run` keys and in the Startup folder were already kept in the portable
root. Two ways pass neither through the registry functions nor through a user folder:

- **Scheduled tasks.** An application asks the Task Scheduler service, and the service stores the
  task. Firefox registers its background updater this way at its first start.
- **`RegisterApplicationRestart`.** Firefox and Notepad++ ask Windows to start them again after a
  restart.

A third way starts a program at once. An application that runs as administrator reaches Explorer
through its list of windows (`ShellWindows`) and has it start a program without administrator
rights. Zoom starts its safety check this way, and the check wrote to the host's `%APPDATA%\Zoom`.

The audit of host writes missed the first two: it lists what an application's own processes write.

## Decision

The engine refuses the first two always. Creating either Task Scheduler class (`taskschd.dll`'s and the older one
of `mstask.dll`) through `CoCreateInstance`, `CoCreateInstanceEx` or `CoGetClassObject` returns
`E_ACCESSDENIED`; every other class is forwarded. `schtasks.exe` uses the same classes, and as a
child it carries the engine. `RegisterApplicationRestart` returns `E_FAIL`, the failure it
documents.

An application that runs as administrator is refused the `ShellWindows` class in the same way.
Without those rights an application starts its programs itself, with the engine, so there the
class is forwarded: it also tells which folders are open.

## Alternatives

- **Accept the task and start the application through `ppm`.** The entry would still be written to
  the host and would point at a drive that may be absent or belong to another PC.
- **Keep the tasks in the portable root and answer as if they were registered.** The application
  would believe that something runs which never does. An error is the truth, and applications have
  to handle it, because administrators can switch the Task Scheduler off.
- **Remove the entries when the application ends.** A crash or a pulled drive leaves them behind.

## Consequences

- Nothing of an application runs while it is closed. Firefox does not update itself in the
  background; `ppm update` does that.
- An application cannot read the host's scheduled tasks either.
- Not covered: a task registered through WMI (PowerShell's `Register-ScheduledTask`), and Windows
  services, which need administrator rights. None of the 14 windowed applications tried left
  either; `tools/probes/autostart_report.ps1` looks for both.
