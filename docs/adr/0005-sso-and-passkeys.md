# ADR 0005: Single sign-on and passkeys without new crypto libraries

Date: 15 December 2026. Status: accepted.

## Context

Phase 2 adds OpenID Connect single sign-on and passkeys (WebAuthn) to the
console. The usual Rust crates were considered:

- `openidconnect` and `jsonwebtoken` verify RSA with the `rsa` crate or pull
  in a second crypto stack. The `rsa` crate carries an unfixed timing
  advisory (RUSTSEC-2023-0071, the Marvin attack). Signature verification
  does not touch the private key, so it is not directly affected, but the
  advisory would have to be ignored in `cargo deny` for good.
- `webauthn-rs` depends on OpenSSL, which ZenTrust otherwise avoids (one
  crypto library, `ring`, everywhere; static builds; no system OpenSSL on the
  appliance or clients).

What we need is narrow: verify ID tokens signed with RS256, ES256 or EdDSA,
and verify WebAuthn registration and assertion for ES256 and EdDSA with
attestation `none`. `ring` already verifies all of these signature types.

## Decision

1. Write the OIDC relying party in `zt-controller/src/oidc.rs`: discovery,
   JWKS, code flow with PKCE (S256), hashed single-use state, nonce, and ID
   token checks (alg allow-list, key type matched to alg, `iss`, `aud`,
   `azp`, `exp`, `iat`, `nonce`, `sub`). HTTP goes through a small
   HTTPS-only client (`httpc.rs`) with a 10 s timeout and a 1 MiB cap.
2. Write the WebAuthn relying party in `webauthn.rs`, with a minimal CBOR
   decoder limited to what attestation objects and COSE keys use (depth and
   size limited). User presence and verification are required; the RP id
   hash, origin, challenge (single use, 5 minutes), credential id and
   signature counter are checked. Attestation statements are not verified
   (`none`), as with most consumer passkeys.
3. Test both against fixtures: an RSA key from OpenSSL for RS256, generated
   ES256 and Ed25519 keys, algorithm confusion and wrong-audience cases, a
   software authenticator for WebAuthn, a mock identity provider over TLS in
   an integration test, and Chromium's virtual authenticator in the console
   end-to-end test.

## Consequences

- No new crypto dependency and no ignored advisories; `cargo deny` stays
  strict.
- We own about 1,000 lines of security-critical parsing and verification.
  This code is first in line for the external review and for fuzzing
  (CBOR decoder, JWT parsing).
- Attestation (proving the authenticator's make and model) is out of scope.
  If a customer needs to restrict passkeys to certified hardware keys, add
  `packed` attestation with a metadata allow-list.
- Only the features above are supported: no encrypted ID tokens, no
  front-channel logout, no `private_key_jwt` client authentication yet.
