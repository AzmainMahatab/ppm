# ADR-018: Links and Files Are Directed in the Call That Opens Them

**Status**: Accepted.

## Context

An application opens a link or a file with the shell, and Windows chooses the program. In a profile, the profile's
applications should be chosen (`provides.opens` and `use.opens`, SPEC 2.3). The obvious place is the registry, of
which every profile has a layer of its own.

It is not enough. For a link or file type the PC's user has chosen a program for (`UserChoice`), Windows accepts
another choice only with a hash over the user, the program and the time. A class registered in the profile's layer
was ignored for `https` and `.pdf`, and a choice without a valid hash counted as none. Only types nobody had chosen
a program for followed the layer (probe in [R66](../roadmap/R66.md#r66b-links-and-file-types-within-a-profile)).

## Decision

- `ppm` writes who opens what to `Profiles/<id>/system/open/opens.json`, and beside it, for each application that
  opens something, the small program of [ADR-017](017-commands-through-small-programs.md) under the application's
  id. It starts the application with that application's own variables.
- Links an application registers in the profile's layer count as offered by it, with the arguments of the registered
  command. `ppm` reads them when an application starts, and recognizes the program by the end of its path
  (`Apps\<arch>\<target_dir>\<executable>`), because the drive letter may have changed since. Many applications register
  their links at every start, so no arguments have to be kept for them by hand.
- The engine's hooks of `ShellExecuteExW`, `ShellExecuteExA`, `ShellExecuteW` and `ShellExecuteA` start this program
  with the link or path instead. They act on the verb `open` and on none, when the application names a file or link
  and not a class or a shell item of its own.
- `AssocQueryStringW` names this program and its command line, for applications that look for the program and start
  it themselves.
- What is turned off is answered as something no program is registered for (`ERROR_NO_ASSOCIATION`).

## Alternatives

- **A valid hash in the profile's layer.** It would imitate a protection Microsoft does not document, and stop
  working when Microsoft changes it.
- **Naming a class of the profile in the call** (`SEE_MASK_CLASSNAME`). It works, but needs classes in the registry
  as well, with the path of the root in them, which changes with the drive.

- **Leaving registered links to Windows.** It follows the layer for them, but the path in it is wrong after a move, and
  the profile could neither show them nor turn them off.

## Consequences

- File types an application registers are not taken over: applications register far more of them than the user
  expects to change, while a link scheme usually belongs to one application.
- A link is one argument: a quote in it is passed on as `%22`, so that it cannot add arguments.
- Not directed: what an application opens as a shell item or through a menu of the shell, a shortcut (`.lnk`, `.url`)
  to something, and what an application learns from the registry or from `IApplicationAssociationRegistration`. That
  one answers with the name of a registered class, and a portable application has registered none.
- With `"fallback": "none"` the engine asks Windows which program would open the link or file, and lets it only when
  the program, or the package of a Store app, lies in Windows' own folder or in the root.
- The end-to-end test `applications_open_links_and_files_with_the_ones_of_their_profile` holds this contract.
