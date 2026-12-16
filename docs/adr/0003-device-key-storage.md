# ADR 0003: Device key storage

- Status: accepted; Linux TPM backend proven in Phase 0, other platforms in Phase 1
- Date: 2026-12-15

## Context

A device's WireGuard and discovery secrets *are* its identity on the mesh.
If someone copies them, they can impersonate the device from anywhere until
the key is revoked. The plan requires keys that "cannot be copied off the
device".

WireGuard uses X25519. TPM 2.0 chips implement RSA and NIST curves, not
Curve25519, so the WireGuard key cannot be generated and used *inside* the
TPM.

## Decision

1. **Seal, don't store.** The node keeps its secrets in a file, but on
   hardware that supports it the file holds a blob sealed to the device's
   TPM: a `fixedTPM`, `fixedParent` keyed-hash object under an ECC P-256
   storage key derived from the TPM's owner seed. Only that chip can load
   it. The secret is in process memory only while the node runs. (Tailscale
   uses the same model for node state on Windows and Linux.)
2. **One trait, one backend per platform** (`zt_keystore::Sealer`):

   | Platform | Backend | Phase |
   | --- | --- | --- |
   | Linux | TPM 2.0 via TCG TSS (`tss-esapi`, `libtss2`), `/dev/tpmrm0` | 0 (proven), default-on in 1 |
   | Windows | CNG Platform Crypto Provider (TPM) | 1 |
   | macOS | Keychain item, access-controlled to the signed daemon | 3 |
   | iOS, Android | Keychain / Secure Enclave, Android Keystore | 4 |
   | No TPM | File with mode 0600; reported as a posture attribute so policy can refuse such devices | 0 (done) |

3. **Phase 1 additions:** a second, non-exportable P-256 key generated inside
   the TPM to sign enrolment and posture reports (so the controller can tell
   a report came from that chip), and an optional PCR policy binding the
   sealed blob to Secure Boot state.

## Evidence (Phase 0)

`lab/tpm-test.sh` runs against two software TPMs (`swtpm`):

| Test | Result |
| --- | --- |
| Seal, reconnect, unseal on the same TPM | Same secret back; the secret never appears in the blob |
| Flip one bit of the blob | TPM refuses: integrity check failed |
| Copy the blob to a different TPM | TPM refuses: integrity check failed |

`zt-node --tpm swtpm:host=127.0.0.1,port=2321` (built with `--features tpm`)
creates a 244-byte sealed key file (mode 0600, magic `ZTK1`), reuses it on
restart, and refuses to start with the same file on another TPM.

## Consequences

- Linux builds with TPM support link `libtss2` (BSD-2-Clause, C). The
  feature is off by default so other platforms and CI jobs build without it.
- A TPM reset or motherboard swap makes the key unrecoverable by design. The
  device simply re-enrols (Phase 1); nothing else depends on the old key.
- Memory of a running node can still be read by an attacker with root on the
  device. Sealing protects against copying the file and against offline
  theft, not against a compromised running OS.
