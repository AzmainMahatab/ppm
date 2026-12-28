# ADR-013: Encrypt for the Portable Root, Not for One PC

**Status**: Accepted

## Context

`CryptProtectData` encrypts data for the signed-in Windows account. Browsers and Electron
applications protect their saved sign-ins with it. The key belongs to one account on one PC, so an
application carried to another PC finds its files and cannot read its secrets.

## Decision

The engine answers `CryptProtectData` and `CryptUnprotectData` itself, with AES-256-GCM and a random
key in `Profiles/<id>/system/secrets.key`, made on first use.

- Data that Windows encrypted is passed on to Windows, so what an application saved before stays
  readable on the PC where it was saved.
- Changed data, or a wrong entropy, is refused as Windows refuses it.
- When the key cannot be read or written, the call fails. Falling back to Windows' key would store
  secrets that are lost on the next PC, unnoticed.
- A damaged key file is never replaced.

## Alternatives

- **Leave it to Windows.** Sign-ins would not move with the folder, which is the purpose of `ppm`.
- **Protect the key with a password of the user.** Every start would ask for it. The project does
  not aim to protect the secrets from whoever holds the drive.
- **Return the data unencrypted.** Applications rely on changed data and a wrong entropy being
  refused.

## Consequences

- Whoever holds the portable folder can read what its applications have encrypted, as is already the
  case for their stored credentials (SPEC 3.2). Losing the drive means changing the passwords on it.
- Secrets saved before this change stay tied to the PC where they were saved, until the application
  saves them again.
- Not covered: the newer `NCryptProtectSecret`, for which no application is known.
