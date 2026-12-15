# ADR 0001: WireGuard implementation

- Status: accepted for Phase 0, to be re-checked at the Phase 1 gate
- Date: 2026-12-15

## Decision

Use **`gotatun-noise` 0.1.0** (Mullvad, MPL-2.0) as the WireGuard protocol
core, with the `ring` crypto backend. ZenTrust owns the UDP socket, the TUN
device and the event loop; the library only turns packets into packets.

Keep **`boringtun` 0.7.1** (Cloudflare, BSD-3-Clause) as the fallback. Its
`noise::Tunn` has the same shape, so a switch touches one module
(`zt-node/src/node.rs`).

Linux gateways may later use kernel WireGuard for throughput; that is a
Phase 2 optimisation and does not change the wire protocol.

## Options considered

| Option | For | Against |
| --- | --- | --- |
| `gotatun` full device (socket + TUN) | Least code to write | Owns the UDP socket, so NAT traversal cannot share it (Tailscale's first rule). |
| **`gotatun-noise`** | Sans-IO `Tunn` state machine; `#![forbid(unsafe_code)]`; maintained by Mullvad, whose GotaTun has independent audits; built-in cookie and rate limiter | First release on crates.io was 8 December 2026, so the crate split is new. |
| `boringtun` 0.7.1 `noise` module | Mature lineage; same API shape | Upstream says it is being restructured; slower release pace. |
| NepTUN (NordSecurity) | Same lineage | Not published on crates.io; git dependency only. |
| WireGuardNT / kernel module | Fastest | GPLv2 source; per-platform; cannot share our socket. |

## Consequences

- MPL-2.0 is file-level copyleft. We use the crate unmodified, so ZenTrust's
  own code stays proprietary. If we ever patch `gotatun-noise` files, those
  patched files must be published. Recorded in `deny.toml`'s licence policy.
- Versions are pinned through `Cargo.lock`; upgrades are reviewed.
- We must call `RateLimiter::verify_packet` before `Tunn::handle_incoming_packet`
  (MAC1 check and handshake rate limit). The node does.
- WireGuard pads plaintext to 16 bytes; the receiver trims by the IPv4 total
  length before delivery.
