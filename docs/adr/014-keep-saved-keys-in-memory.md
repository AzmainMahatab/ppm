# ADR-014: Give an Application Its Saved Keys From Memory

**Status**: Accepted

## Context

An application saves a private key by name with `NCryptCreatePersistedKey`; Discord does, and Chromium
can. A Windows service writes the key into the host user's profile, so no redirected folder reaches it.
The key stays on the PC and is missing on the next one.

Windows' TLS uses the key of a client certificate from a service too, and looks for it in the host's
profile. A key that exists only in the application's memory fails there (tried 2026-12-27).

## Decision

The engine makes the key without a name, which keeps it in memory, saves a copy in
`Profiles/<id>/system/keys.json` when the application completes it, and imports it again when its name is opened.

- A key the portable root does not have is looked up on the host, so certificates the user has on a PC
  keep working. Deleting such a key hides it from the application and leaves it on the host.
- When the application ties one of its keys to a certificate, the key is placed on the host as well.
  It never replaces a key of the user, and is removed when the application deletes or replaces the key.
  The copy is recognized by its public key, because on another PC that name can belong to the user's own.
- Listing keys shows the application's own and the host's. Windows finds the key of a new certificate that
  way; with the key missing, it goes on to smart cards and asks the user for one (seen 2026-12-27).
- Keys imported together with a certificate stay with Windows, as before.
- The file is readable, like the stored credentials (SPEC 3.2). A damaged file is never written over.

## Alternatives

- **Put every key on the host while the application runs.** TLS would work without exceptions, but a
  crash or a pulled drive leaves the user's keys on somebody else's PC.
- **Redirect the folder.** It works for the older functions, which write the file themselves. It would
  also move the certificate store and break signing in with certificates, and no application was found
  that needs it.

## Consequences

- The key of a certificate still stays on the host.
- Keys of a security chip, of Windows Hello and of the whole PC belong to that PC and are not covered.
