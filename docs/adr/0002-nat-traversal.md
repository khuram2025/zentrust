# ADR 0002: NAT traversal approach

- Status: accepted for Phase 0
- Date: 2026-12-15

## Decision

Use a small purpose-built "disco" protocol (sealed ping and pong on the shared
UDP socket) with a sans-IO path manager, following the model Tailscale
describes in "How NAT traversal works". Traffic starts on the relay and moves
to a direct path once a pong proves it works.

Do not adopt `str0m`'s ICE agent for now. Revisit if we need full ICE
features (TURN over TCP, consent freshness to RFC 7675, IPv6 candidate
priorities).

## Why

- One socket for STUN, discovery, relay and WireGuard, so the NAT mapping we
  learn is the one WireGuard uses.
- Discovery is authenticated with keys the controller distributes. Plain ICE
  connectivity checks would need STUN short-term credentials exchanged over
  signalling; ours reuse device keys.
- About 300 lines with 7 unit tests using simulated time; no WebRTC
  dependency tree.

## Evidence

`lab/nat-lab.sh` (Linux network namespaces, nftables NAT that drops
unsolicited inbound packets like a home router):

| Scenario | Result |
| --- | --- |
| Port-preserving NAT on both sides | Direct path, 5/5 overlay pings |
| Random port per destination on both sides | Relay, 5/5 overlay pings |
| Direct path blocked, then unblocked | Relay, then direct again, pings at each stage |
| NAT A gets a new public IP | Direct at the new address |

## Not yet covered (Phase 1)

- Relay over TCP/443 (WebSocket or HTTPS) for networks that block UDP.
- ~~UPnP, NAT-PMP and PCP port mapping.~~ Done in 0.0.5 (protocol spec
  section 4.1, NAT lab scenario `portmap` with miniupnpd).
- IPv6 candidates.
- Birthday-style probing for one hard NAT.
- Clients behind the same NAT without hairpinning use local candidates, which
  the node already advertises; a lab scenario for it is still to be added.
