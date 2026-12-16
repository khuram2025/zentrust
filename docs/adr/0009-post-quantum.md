# ADR 0009: Hybrid post-quantum key exchange for tunnels and TLS

Date: 15 December 2026. Status: accepted.

## Context

An attacker can record ZenTrust traffic today and decrypt it once a large
quantum computer breaks X25519 ("harvest now, decrypt later", threat T11).
Both the WireGuard tunnels and the TLS control channel use X25519. NIST
standardised ML-KEM (FIPS 203) in 2024; browsers and TLS libraries now use
the hybrid X25519MLKEM768 group. The build stays on ring, which has no
ML-KEM, and is proprietary, so dependencies must be permissive.

## Decision

1. **TLS: X25519MLKEM768, implemented in `zt-tls::pq`.** RustCrypto's
   `ml-kem` (Apache-2.0 or MIT, pure Rust) for ML-KEM-768 and ring for
   X25519, in rustls' wire layout (ML-KEM first). The device listener and
   the device client accept only this group, so the control channel cannot
   be downgraded. The admin listener and outbound connections (identity
   providers, SIEM) prefer it and fall back to X25519. Verified against
   Chromium (BoringSSL), which negotiates X25519MLKEM768 with the admin
   listener.
2. **WireGuard: ML-KEM in the pre-shared key slot.** WireGuard's own
   design answer to quantum attackers. The two peers agree the key with
   ML-KEM-768 over sealed discovery messages (direct or relayed; the relay
   now forwards discovery frames as opaque payloads), renew it every 5
   minutes with fresh key pairs, and never run a tunnel without one: a new
   tunnel starts with a random key that only one side has. This is the
   approach of Rosenpass, without a second daemon or protocol.
3. **Hybrid, not replacement.** X25519 stays in both places. The connection
   holds if either ML-KEM or X25519 holds.

## Consequences

- Recorded tunnel and control traffic stays confidential against a future
  quantum computer.
- A tunnel comes up one exchange later (a few milliseconds direct, about a
  second through the relay).
- Discovery messages carrying the exchange are about 1.3 KB, above the
  overlay MTU but within a 1500-byte underlay MTU.
- An attacker with a quantum computer who is active during the exchange
  could intercept it, because the exchange is authenticated classically.
  Signatures stay Ed25519. Both are listed as residual risks.
- The hand-written TLS group and the exchange need the external
  cryptography review planned before release, like ADR 0005.
