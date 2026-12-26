# ADR-010: The Application Catalog Is Separate and Signed

**Status**: Accepted

## Context

The list of applications was compiled into `ppm`, and `ppm init` wrote it into a folder's
`.ppm/apps.json` once. A new or corrected application therefore needed a new `ppm`, and even that
never reached a folder already in use, because `init` rightly leaves a user's file alone.

An entry says what is downloaded and run. Whoever can change the list on its way to a user can run
programs on that user's computer.

## Decision

**A repository of its own.** The applications live in
[`ppm-catalog`](https://github.com/AzmainMahatab/ppm-catalog), one file each. A change there is
checked, the changed applications are installed and run on x64 and ARM64, and the list is then
signed and published as that repository's latest release. `ppm` downloads it at setup, before an
install or update and when it looks for updates, never when an application is opened. Without a
connection the last list is used.

**Two lists in a folder.** `.ppm/catalog.json` is the catalog's and replaced as a whole.
`.ppm/apps.json` is the user's and never overwritten; its entry counts where both define an id.

**Signed, with a key `ppm` carries.** The published file holds the list as text and a
[minisign](https://jedisct1.github.io/minisign/) signature (Ed25519) over it, in one file so that a
list never arrives with the signature of another. `ppm` refuses a list without a valid signature
from a key it knows, and one published before the list it has. Verification is the
`minisign-verify` crate, written by minisign's author, without dependencies. A second, reserve key
is trusted from the start and kept offline, so that a lost or stolen key does not cut off the
versions already in use.

**A list outlives the `ppm` that reads it.** Each entry is read on its own. One that a `ppm` does
not understand, or that asks for a newer one through `requires_ppm`, is shown as needing it, and the
others work as always. Only a change no existing version could read gets another file name.

**What is installed stays usable.** `ppm` keeps the last definition it understood of an application
that left the catalog or moved beyond it. Such an application still opens and can be uninstalled,
but is neither installed nor updated: it may have been withdrawn for a reason.

## Alternatives

* **Download the list from `ppm`'s own repository.** Users would not need a new `ppm` either, but
  every application change would run the engine's build and tests, share its history and release
  list, and need write access to the engine's code.
* **Trust HTTPS alone**, as for the applications themselves. A publisher can only replace its own
  application; the list decides about all of them, for every user at once, without anything being
  installed anew. A signature costs one small dependency.
* **Keep a copy inside `ppm` for the first start.** Installing needs the network in any case, and
  the copy would be a second source that ages.

## Consequences

* Folders set up by an earlier `ppm` move over at the first refresh: entries of `apps.json` that are
  exactly what 0.1 or 0.2 wrote leave it, and changed ones stay the user's.
* `target_dir` and `executable` of a published entry can never change, because an installed
  application is found by them. The catalog's checks refuse such a change.
* A folder that is set up without a connection has no applications to offer until it has one.
* The signature proves who published the list, not that it is the newest: whoever controls the
  connection can keep a user on the list they have. They cannot give them an older one.
