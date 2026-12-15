# ZenTrust

On-premises zero trust mesh networking: a self-hosted controller appliance and
Rust clients that build direct WireGuard tunnels between devices, with a relay
for networks where a direct path is impossible. No vendor cloud.

**Status: Phase 1 (core mesh).** Enrolment, signed network maps, default-deny
policy, an admin console with TOTP, and the NAT traversal from Phase 0. It has
not been through an external security review yet; see
[the threat model](docs/spec/threat-model.md) for what is and is not covered.

## What works today

- `zt-controller`: the appliance service. PostgreSQL for state, a device API
  (enrolment over pinned TLS 1.3, then a WebSocket control channel) and an
  admin API plus web console on a separate listener. Signs every network map
  and relay token with an Ed25519 key that devices pin at enrolment.
- Policy: default deny. Rules allow traffic from users, groups, tags or devices
  to others on given protocols and ports. The controller compiles a per-device
  view; each client enforces it with a stateful packet filter, so a peer that
  is not allowed cannot even send a packet into the tunnel.
- Admin: users with Argon2id passwords and mandatory TOTP, roles (owner,
  network admin, policy admin, helpdesk, auditor), lockout and rate limits,
  device approval and revocation, reusable or one-time setup keys, settings,
  and a hash-chained audit log that can be verified.
- `zt-node` (Linux and Windows): enrols with a setup key or a user's password
  and TOTP, keeps the control channel up with backoff, caches the last signed
  map, and fails closed when the map expires or the device is revoked. Finds a
  direct path through NATs with STUN and sealed discovery pings; falls back to
  the relay and returns to direct automatically.
- `zt-edge`: STUN responder and a relay that only sees ciphertext and only
  serves devices holding a controller-signed relay token. The controller can
  run it in process (`--edge-listen`).
- Device keys sealed to the TPM 2.0 on Linux (`zt-node --tpm`, built with
  `--features tpm`).

## Layout

| Path | What it is |
| --- | --- |
| `crates/zt-controller` | Controller library, `zt-controller` binary, migrations |
| `crates/zt-policy` | Rule model, compiler and stateful packet filter |
| `crates/zt-tls` | TLS identities, SPKI pinning and verifiers shared by controller and node |
| `crates/zt-wire` | Datagram demultiplexing, sealed discovery, relay frames, control-plane messages and signatures |
| `crates/zt-node` | Node library (path manager, runtime, control loop, key store) and `zt-node` binary |
| `crates/zt-edge` | STUN and relay library and `zt-edge` binary |
| `crates/zt-stun` | Minimal STUN Binding codec |
| `crates/zt-keystore` | Hardware sealing of device secrets (TPM 2.0 behind the `tpm` feature) |
| `console` | Admin console (React, TypeScript, Vite) |
| `docs/spec` | Protocol specification and threat model |
| `docs/adr` | Architecture decision records |
| `lab` | NAT traversal lab and TPM sealing test |

## Build and test

```sh
cargo build --workspace --release
(cd console && npm ci && npm run build)       # admin console into console/dist

# Controller tests need a PostgreSQL role that can create databases.
export ZT_TEST_DATABASE_URL=postgres://zentrust:zentrust@localhost:5432/postgres
cargo test --workspace                        # unit, controller API and mesh end-to-end tests
cargo deny check                              # licences, advisories, sources
sudo lab/nat-lab.sh all                       # NAT gate against a real controller (root, nftables, PostgreSQL)
lab/tpm-test.sh                               # TPM sealing on two software TPMs
```

Without `ZT_TEST_DATABASE_URL` the tests that need a database are skipped;
set `ZT_REQUIRE_DB=1` to make them fail instead (CI does).

## Try it by hand

On the appliance (PostgreSQL running, database `zentrust` owned by the
service user):

```sh
zt-controller create-user --username admin --role owner      # prompts for a password
zt-controller serve --name vpn.example.internal \
    --edge-listen 0.0.0.0:3478 --edge-public 198.51.100.10:3478 \
    --console-dir console/dist
zt-controller pin --name vpn.example.internal                # prints the pin devices need
```

The console listens on `https://127.0.0.1:9443` by default; reach it through
an SSH tunnel or bind `--admin-listen` to the management interface. Sign in,
change the password, set up TOTP, then create a setup key and allow rules
(or use `zt-controller create-setup-key` and `zt-controller add-rule`).

On each device (root or Administrator, for the TUN interface):

```sh
zt-node enrol --controller https://vpn.example.internal:8443 \
    --pin <pin printed above> --setup-key <key> --name laptop
zt-node up
zt-node status
```

## Licence

Proprietary. All rights reserved.
