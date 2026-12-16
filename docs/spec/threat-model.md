# ZenTrust threat model (Phase 0)

Status: draft. Revisit at every phase gate. "Status" says where each control
stands in this repository today.

## Assets

| Asset | Why it matters |
| --- | --- |
| Device WireGuard and discovery secrets | Whoever holds them is that device on the mesh. |
| Controller signing keys (Phase 1) | Whoever holds them decides who may talk to whom. |
| Traffic inside the overlay | Customer data. |
| Network map: who exists, where they are, what they may reach | Reconnaissance value; integrity decides access. |
| Audit log (Phase 2) | Evidence; must survive an attacker who reaches the appliance. |

## Trust boundaries

1. Between devices: each device trusts only peers the controller lists, and
   only for the overlay address the controller assigned them.
2. Between a device and the relay: the relay is **untrusted** for
   confidentiality and integrity. It is trusted only to forward.
3. Between a device and the controller: the controller is trusted for policy.
   Network lock (Phase 4) removes its power to add devices on its own.
4. Between the local user and the node daemon (Phase 1): the daemon runs
   privileged; the tray app and CLI do not.

## Adversaries

- **On-path network attacker** (coffee-shop Wi-Fi, ISP): can read, drop,
  replay, inject and reorder underlay packets.
- **Malicious or compromised relay.**
- **Compromised or rogue device** already on the mesh.
- **Thief** with a powered-off or locked laptop.
- **Local unprivileged user** on a device.
- **Attacker with access to the appliance** (Phase 1 onward).

## Threats and controls

| # | Threat | Control | Status |
| --- | --- | --- | --- |
| T1 | On-path attacker reads or alters overlay traffic | WireGuard (ChaCha20-Poly1305, forward secrecy, replay window) | Done |
| T2 | On-path attacker forges discovery to redirect traffic | Pings and pongs sealed with per-pair keys; a pong counts only with a fresh transaction id sent to that address; WireGuard still authenticates every data packet | Done |
| T3 | Attacker replays an old pong to keep a dead path alive | Transaction ids are single use and expire in 5 s | Done |
| T4 | Relay reads or alters traffic | Relay sees only WireGuard ciphertext | Done |
| T5 | Relay client claims another node's identity when forwarding | Relay derives the sender from the registered source address | Done |
| T6 | Anyone re-registers a victim's key on the relay to capture its relayed ciphertext (denial of service) | Controller-issued relay token and signed registration | **Phase 1** |
| T7 | Rogue peer sends packets with another peer's overlay source address | Receiver drops packets whose source is not the sender's assigned address | Done |
| T8 | Node is tricked into sending overlay traffic to an unknown destination | Only addresses of listed peers are routed; others dropped | Done |
| T9 | Any node can join and see every other node | Signalling has no authentication in Phase 0 | **Phase 1**: SSO or setup-key enrolment, mutually authenticated TLS, policy-filtered signed maps |
| T10 | Stolen or copied device key file | Mode 0600 enforced; world-readable key files are refused. With `--tpm`, the file is sealed to the device's TPM and useless elsewhere (ADR 0003) | Linux TPM proven in Phase 0 (opt-in). Windows backend and default-on in **Phase 1** |
| T11 | Recorded traffic decrypted later by a quantum computer | Hybrid ML-KEM into the WireGuard pre-shared key slot | **Phase 4** |
| T12 | Denial of service with handshake floods | WireGuard cookie mechanism and per-device rate limiter (`gotatun-noise`) | Done in the library; load test in Phase 1 |
| T13 | Malformed packets crash the parser | Rust with `unsafe_code = "forbid"` in all our crates; parsers return `None` on bad input and are unit-tested with malformed cases | Done; fuzzing in Phase 1 |
| T14 | Malicious dependency | Licence, advisory and source checks with `cargo deny` in CI; lockfile committed; toolchain pinned | Done; SBOM and signed builds in Phase 3 |
| T15 | Local unprivileged user controls the daemon | Phase 0 has no IPC. Phase 1 IPC must authenticate the caller (lesson from NetBird advisory GHSA-qcpp-8vwj-hhwr) | **Phase 1** |
| T16 | Coordinator learns all device addresses | Inherent to coordination; minimise retention and log access | Phase 2 |

## Residual risks accepted for Phase 0

Phase 0 is a lab spike and must not run on production networks. T6, T9 and
T15 are open by design until Phase 1, and T10 is only closed on Linux with
`--tpm`.
