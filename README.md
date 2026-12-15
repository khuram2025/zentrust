# ZenTrust

On-premises zero trust mesh networking: a self-hosted controller appliance and
Rust clients that build direct WireGuard tunnels between devices, with a relay
for networks where a direct path is impossible. No vendor cloud.

**Status: Phase 0 (foundations).** This is a lab spike. Do not run it on a
production network: Phase 0 has no enrolment, authentication or policy (see
[the threat model](docs/spec/threat-model.md)).

## What works today

- `zt-node`: joins the mesh, creates a TUN interface, and carries IPv4 between
  peers over WireGuard. Finds a direct path through NATs with STUN and sealed
  discovery pings; falls back to the relay and returns to direct automatically.
- `zt-edge`: STUN responder, relay that only sees ciphertext, and a Phase 0
  signalling service.
- Device keys sealed to the TPM 2.0 on Linux (`zt-node --tpm`, built with
  `--features tpm`), so a copied key file is useless on another machine.
- A NAT lab (`lab/nat-lab.sh`) that proves the Phase 0 gate on Linux network
  namespaces: direct through NATs, relay through symmetric NATs, failover and
  recovery, and a public IP change.

## Layout

| Path | What it is |
| --- | --- |
| `crates/zt-stun` | Minimal STUN Binding codec |
| `crates/zt-wire` | Datagram demultiplexing, sealed discovery messages, relay frames, signalling types |
| `crates/zt-node` | Node library (sans-IO path manager, runtime, key store) and `zt-node` binary |
| `crates/zt-edge` | Edge library and `zt-edge` binary |
| `crates/zt-keystore` | Hardware sealing of device secrets (TPM 2.0 backend behind the `tpm` feature) |
| `docs/spec` | Protocol specification and threat model |
| `docs/adr` | Architecture decision records |
| `lab` | NAT traversal lab and TPM sealing test |

## Build and test

```sh
cargo build --workspace
cargo test --workspace          # unit tests + loopback end-to-end tests
cargo deny check                # licences, advisories, sources
sudo lab/nat-lab.sh all         # NAT gate test (Linux, root, nftables)
lab/tpm-test.sh                 # TPM sealing on two software TPMs (swtpm, libtss2-dev)
```

## Try it by hand

```sh
# on a host both devices can reach
zt-edge --udp 0.0.0.0:3478 --tcp 0.0.0.0:7000

# on each device (root, for the TUN interface)
sudo zt-node --name laptop --ip 100.64.0.1 --edge <edge-ip> --key-file /var/lib/zentrust/node.key
sudo zt-node --name server --ip 100.64.0.2 --edge <edge-ip> --key-file /var/lib/zentrust/node.key
ping 100.64.0.2
```

## Licence

Proprietary. All rights reserved.
