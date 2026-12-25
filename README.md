# ZenTrust

On-premises zero trust mesh networking: a self-hosted controller appliance and
Rust clients that build direct WireGuard tunnels between devices, with a relay
for networks where a direct path is impossible. No vendor cloud.

**Status: every planned phase is built (Phases 0 to 4); this is a lab candidate.**
Not yet production ready: it has not had an independent security review or
penetration test, release artifacts are not code-signed, and TPM sealing has
been tested on software TPMs only. See [the threat model](docs/spec/threat-model.md)
for what is and is not covered, and [the lab report](docs/lab/README.md) for
what was verified where (build only, simulated, or on real machines).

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
- `zt-node` (Linux, Windows and macOS): enrols with a setup key or a user's password
  and TOTP, keeps the control channel up with backoff, caches the last signed
  map, and fails closed when the map expires or the device is revoked. Finds a
  direct path through NATs with STUN and sealed discovery pings; falls back to
  the relay and returns to direct automatically. Where a network blocks UDP,
  it relays over TLS to the controller's device port instead
  ([protocol 7.1](docs/spec/protocol.md#71-relay-over-tls-for-networks-that-block-udp)).
- `zt-edge`: STUN responder and a relay that only sees ciphertext and only
  serves devices holding a controller-signed relay token. The controller can
  run it in process (`--edge-listen`).
- Device keys sealed to the TPM 2.0 (`zt-node --tpm`: on Linux built with
  `--features tpm`, on Windows `--tpm platform`).

Added in Phase 2:

- **Time-based access.** Rules can start and end at set times and hold only
  during weekly hours in a time zone. Grants carry their end time to the
  device, which closes them on time even when it cannot reach the
  controller.
- **Just-in-time access.** Rules marked "on request" grant nothing until a
  user asks with a reason and a duration and another administrator
  approves; the access then closes by itself.
- **Device health (posture).** Checks for client and OS version, host
  firewall, disk encryption, running processes (EDR) and files, defined on
  the controller and pushed to devices. Rules can require checks; failing a
  required check quarantines the device, which then reaches only
  remediation rules. Administrators can quarantine by hand too. Results are
  reported by the client over its authenticated control channel: they show
  what the device says about itself, so a fully compromised device can lie
  (see the threat model) Two kinds are judged by the controller
  instead and cannot be faked by the device: the network its connection
  comes from, and attributes an EDR or MDM server reports through the API.
- **Isolation rules** that block all traffic between sets of devices and win
  over every allow rule.
- **Gateways.** `zt-node up --advertise-route 10.20.0.0/16` offers a network;
  once an administrator approves it, rules can name it as a destination.
- **Private DNS.** Devices resolve each other as `name.zt.internal`, but only
  names of devices they may reach.
- **SIEM.** The audit trail goes to a syslog collector (RFC 5424, TCP or TLS)
  in order and without gaps.
- **Sign-in.** OpenID Connect single sign-on (Entra ID, Okta, Keycloak and
  others) and passkeys, beside passwords with TOTP.
- **Enrolment by code.** `zt-node enrol` without a setup key shows a code;
  the user enters it under *My devices* in the console and confirms the
  device.

Added in Phase 3:

- **Appliance.** Unattended Ubuntu install with an encrypted disk unlocked
  by the TPM (autoinstall file validated, not yet run on hardware), nftables host firewall, AppArmor profiles, tight systemd
  sandboxes, SSH and kernel hardening, auditd rules
  ([appliance/](appliance/)). Controller keys are sealed to the TPM
  (`zt-controller --tpm`).
- **Packages.** `zentrust-controller` and `zentrust-node` Debian packages
  (`packaging/deb/build.sh`), a Windows MSI (`packaging/windows`) and a
  macOS package (`packaging/macos`). See
  [installing the clients](docs/operations/windows-and-macos-clients.md).
- **Signed updates.** Releases signed with an offline key (`zt-release`);
  the controller offers them and devices check signature, product,
  platform, version, size and hash before installing ([ADR 0007](docs/adr/0007-signed-updates.md)).
- **Backup and standby.** Encrypted backups (Argon2id and
  ChaCha20-Poly1305), daily on a timer, and a warm standby with PostgreSQL
  streaming replication and keepalived
  ([runbook](docs/operations/backup-and-standby.md)).
- **Monitoring.** Prometheus metrics at `/metrics` on the admin listener,
  read with an auditor API token: devices, connections, quarantines,
  policy recomputes, sign-in failures, expiring tokens
  ([monitoring](docs/operations/monitoring.md)).
- **Connections.** Which device pairs run direct or through the relay, why,
  and what to change; a test between two devices from the console; two weeks
  of history ([how devices connect](docs/operations/connections.md)).
- **Notifications and history.** Administrators hear by webhook or email about
  blocked devices, gateways that are down, waiting approvals and what is about
  to end; the overview charts two weeks of devices, traffic and refused
  connections ([notifications](docs/operations/notifications.md)).
- **Device lifetime.** Devices of users are renewed every 180 days by signing
  in, servers have no end, and temporary devices remove themselves
  ([device access](docs/operations/device-access.md)).
- **Local control socket.** `zt-node status` asks the running client over a
  socket limited to root and the `zentrust-users` group (a local-only named
  pipe on Windows).

Added in Phase 4:

- **Post-quantum.** Every WireGuard handshake mixes in a pre-shared key
  agreed with ML-KEM-768 and renewed every 5 minutes; the control channel
  uses hybrid X25519MLKEM768 TLS only ([ADR 0009](docs/adr/0009-post-quantum.md)).
- **Network lock.** Administrators' lock keys (`zt-lock`) must sign every
  device, so a compromised appliance cannot add one
  ([ADR 0010](docs/adr/0010-network-lock.md)).
- **Exit gateways.** A Linux device that advertises `0.0.0.0/0` can carry
  internet traffic for clients started with `--exit-node NAME`. Such grants
  cover public addresses only, and clients fail closed if the exit goes
  away ([protocol 8.8](docs/spec/protocol.md#88-gateways)).
- **Automation API.** Owners issue expiring, role-scoped API tokens for
  scripts, CI and infrastructure-as-code; the whole admin API is described
  in [docs/api/openapi.yaml](docs/api/openapi.yaml), which a test keeps in
  step with the code.

Added after Phase 4:

- **LAN lockdown and kill switch (Linux).** `zt-node up --lan-lockdown`
  refuses the local network outside the mesh while connected;
  `--kill-switch` keeps mesh traffic (and, with an exit gateway, internet
  traffic) from leaving outside the tunnel even while the client is
  stopped or booting ([Linux client](docs/operations/linux-client.md)).
- **Client tools.** `zt-node status --text`, `zt-node peers` and
  `zt-node netcheck` (controller, UDP and NAT behaviour, router port
  mapping); the client follows local address changes within seconds.
- **RPM package.** `zentrust-node` for RHEL 9 and newer, its rebuilds and
  Fedora, built on AlmaLinux 9 and install-tested on AlmaLinux and Fedora
  in CI; it takes signed RPM updates under the platform `linux-x86_64-rpm`.

## Known gaps against the plan

Planned but not built yet; see [the lab report](docs/lab/README.md#remaining):

- Custom admin roles (the five fixed roles are done).

Deferred by the owner on 2026-12-16 (not being worked on; the existing code
stays):

- macOS: exit gateways, LAN lockdown and the kill switch (done on Linux and
  Windows, including when the appliance requires them).
- Mobile clients.
- Warm standby failover (`appliance/standby`): untested, do not rely on it.
  Run a single appliance and restore from its encrypted backups.
- The load test toward 2,000 devices.

On hold, not for use (merged in 0.0.14 and 0.0.15, off unless configured,
not tested beyond CI): LDAP or Active Directory sync and SAML sign-in. OIDC
sign-in and SCIM provisioning are done.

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
| `crates/zt-keystore` | Hardware sealing of device secrets (TPM 2.0 behind the `tpm` feature, CNG on Windows) |
| `crates/zt-winsys` | The only crate allowed `unsafe`: Windows service and CNG wrappers ([ADR 0008](docs/adr/0008-windows-and-macos-clients.md)) |
| `crates/zt-release` | Release signing tool (`keygen`, `sign`, `verify`) |
| `crates/zt-lock` | Network lock tool for administrators (`keygen`, `init`, `sign`, `update`) |
| `appliance` | Appliance hardening, autoinstall, systemd units, standby scripts |
| `packaging` | Debian, Windows and macOS packages |
| `console` | Admin console (React, TypeScript, Vite) |
| `docs/spec` | Protocol specification and threat model |
| `docs/adr` | Architecture decision records |
| `lab` | NAT traversal lab, TPM sealing test, the acceptance lab (`lab/acceptance`), the CI install test (`lab/ci`) and the VMware pilot installer (`lab/vmware`) |

## Build and test

```sh
cargo build --workspace --release
(cd console && npm ci && npm run build)       # admin console into console/dist

# Controller tests need a PostgreSQL role that can create databases.
export ZT_TEST_DATABASE_URL=postgres://zentrust:zentrust@localhost:5432/postgres
cargo test --workspace                        # unit, controller API and mesh end-to-end tests
cargo deny check                              # licences, advisories, sources
sudo lab/nat-lab.sh all                       # NAT gate (and exit gateway) against a real controller (root, nftables, PostgreSQL)
lab/tpm-test.sh                               # TPM sealing on two software TPMs
console/e2e/run.sh                            # console walkthrough in Chromium (needs Playwright)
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

Leave out `--setup-key` to enrol a person's device: it prints a code such as
`ABCD-EFGH` to enter under *My devices* in the console.

## Licence

Proprietary. All rights reserved.
