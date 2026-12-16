# ADR 0004: Control channel and network maps

Date: 15 December 2026. Status: accepted.

## Context

The plan named gRPC (tonic) for the device channel, mutual TLS with a pinned
controller key, and signed network maps. Phase 1 needed to settle the
transport, the device identity in TLS, the map format and how the edge learns
who may use the relay.

## Decision

1. **WebSocket over HTTPS** instead of gRPC. Both run over the same TLS 1.3
   connection; WebSocket works through HTTP proxies and on port 443 without
   HTTP/2, needs no code generation or `protoc` in the build, and axum and
   tokio-tungstenite already serve it. Messages are JSON, tagged by `type`.
   The protocol version is in the first message (`zentrust/1`).
2. **Device identity is the TLS client certificate**: a self-signed Ed25519
   certificate generated from the identity key on the device. The controller
   accepts any such certificate in the handshake (proof of possession) and
   then authorises by looking the key up. No device CA, so nothing to revoke
   but the database row.
3. **Controller pinning by SPKI hash** (`sha256/<base64>`), given to the
   device at enrolment with the controller URL. Devices trust no CA for the
   controller. The admin console uses a separate certificate that customers
   may replace with one from their own CA.
4. **Maps are signed JSON**: the exact bytes are signed and sent base64, so
   there is no canonicalisation step; the device verifies before parsing.
   A separate Ed25519 map key signs maps and relay tokens, with a different
   context prefix for each purpose.
5. **Relay tokens** let the stateless edge check enrolment with only the
   controller's public map key.
6. **ring** as the rustls provider. rustls 0.23.48 deprecated its ring
   provider because ring lacks post-quantum key exchange. Moving to a
   provider with X25519MLKEM768 is part of Phase 4's post-quantum work.

## Consequences

- One port (8443 by default, or 443) for enrolment and control.
- Scaling: one recompute compiles policy for all devices; for 2,000 devices
  this is milliseconds for typical rule sets. Maps are re-sent only on change
  or at half their lifetime.
- The JSON map for a device with many peers is larger than protobuf would be;
  acceptable at 2,000 devices, and compressible later behind a version bump.
