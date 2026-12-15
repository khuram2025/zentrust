# ADR 0007: Signed client updates distributed by the controller

Date: 15 December 2026. Status: accepted.

## Context

Clients need updates without a vendor cloud, and the update channel must not
become the easiest way to take over every device. The controller is the
obvious distribution point (every device already has a pinned connection to
it), but if it could decide what code devices run, a compromised controller
would own the whole fleet.

## Decision

1. **Release key, offline.** Releases are signed with an Ed25519 release key
   kept on an offline machine or HSM (`zt-release keygen`, `zt-release
   sign`). The signed manifest names the product, platform, version,
   installer kind, file size and SHA-256.
2. **Trust is compiled in.** Clients and the controller trust only the
   release keys given in `ZT_RELEASE_KEYS` when they were built. Builds
   without it (development) accept no updates. The map key cannot sign
   releases: a different key and a different signature context.
3. **The controller stores and offers, devices decide.** `zt-controller
   add-update` refuses releases not signed by a built-in key; an owner then
   offers a release on the console. The signed map tells each device about
   the newest offered release for its platform that is newer than what it
   runs. The device verifies the manifest again with its own keys, refuses
   other platforms, other products and any version that is not newer (no
   downgrades, no reinstalls), downloads the file by hash over the pinned,
   device-authenticated connection with a size cap, and checks hash and size.
4. **Privilege separation on Linux.** The client service is sandboxed and
   cannot install packages. It only stages a verified release and a marker;
   a root unit (`zentrust-update.path` and `.service`) runs `zt-node
   apply-update`, which checks signature, platform, version and file hash
   once more and installs with apt. The staged file name is derived from the
   hash, never from the manifest. On Windows and macOS the service runs as
   the system and installs directly with msiexec or installer.

## Consequences

- A compromised controller can withhold updates or offer an older signed
  release that devices then refuse; it cannot make devices run its own code.
- Losing the release key means re-keying through a release signed by the old
  key that adds the new one, or reinstalling clients. Keep a second key in a
  separate safe and build both into clients.
- Package-level signing (Authenticode for MSI, Apple notarisation, a Debian
  repository key) is still needed so the operating systems themselves trust
  the installers; those certificates come from outside parties.
