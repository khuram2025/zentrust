# ADR 0008: Windows and macOS clients, and the one crate with unsafe code

Date: 15 December 2026. Status: accepted.

## Context

Phase 3 brings the client to macOS and makes Windows a proper managed
install: a service, keys protected by the TPM and an installer. Every
ZenTrust crate forbids `unsafe`. The Windows service control manager and the
CNG key storage API are C interfaces, so some unsafe code is unavoidable.

## Decision

1. **One crate may use `unsafe`: `zt-winsys`.** It holds only thin wrappers
   over Windows APIs: the service dispatcher (through the `windows-service`
   crate) and CNG key storage (`NCrypt*` through `windows-sys`). Its lints
   require one unsafe operation per block and a `SAFETY` comment on each.
   Everything else stays `unsafe_code = "forbid"`. A change to this crate
   needs a second reviewer.
2. **Windows keys: a TPM-resident RSA key wraps an envelope.** The node
   creates the machine key "ZenTrust Device Key" (RSA-2048) in the
   Microsoft Platform Crypto Provider. The key never leaves the TPM. A fresh
   32-byte file key encrypts the key file with ChaCha20-Poly1305; the TPM
   key wraps only that file key (RSA-OAEP with SHA-256). The envelope code
   is shared, safe Rust (`zt_keystore::envelope`), tested on every
   platform; Windows CI runs the same path with the software provider.
   This mirrors Linux, where the envelope is sealed to the TPM through the
   TSS.
3. **Windows service.** The installer registers `ZenTrust` (LocalSystem,
   automatic start) running `zt-node up --windows-service`, with
   `--tpm platform` by default. The service waits until the device is
   enrolled, then joins the mesh, and stops cleanly when the service
   manager or a shutdown asks. Logs go to `node.log` in the state folder.
4. **Windows state folder.** `C:\ProgramData\ZenTrust` is created by the
   installer with a protected ACL: SYSTEM and Administrators only (ProgramData
   otherwise lets every user read).
5. **Windows installer.** WiX v5 builds an MSI with `zt-node.exe` and the
   unmodified Wintun driver DLL, pinned by SHA-256. Release MSIs are signed
   with the company's code-signing certificate.
6. **macOS.** The client uses the next free `utun` interface, `route` for
   routes behind gateways, and one file per mesh domain in `/etc/resolver`
   for split DNS (marked, so only ZenTrust's own files are ever removed).
   A launch daemon runs it once the device is enrolled. Health checks read
   `sw_vers`, the application firewall, FileVault and `ps`. The package is
   built with `pkgbuild` and, for releases, signed with a Developer ID
   Installer certificate and notarised.
7. **macOS keys** stay in a root-only file (0600 in a 0700 folder) for now.
   The Secure Enclave only holds P-256 keys and needs a signed, entitled
   app to use the keychain from a daemon, so it comes with the signed
   macOS release (Phase 4).

## Consequences

- Windows CI builds the MSI, installs it, checks the service runs and the
  state folder is private, and uninstalls it. macOS CI builds and unit-tests
  the client and builds the package.
- Real TPM behaviour on Windows (the Platform Crypto Provider) is exercised
  on real machines during the pilot; hosted runners have no TPM.
- Signing needs company certificates: a Windows code-signing certificate
  and an Apple Developer ID. Until then installers are unsigned and Windows
  SmartScreen and macOS Gatekeeper warn.
