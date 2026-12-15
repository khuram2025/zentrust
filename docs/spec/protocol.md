# ZenTrust protocol specification

Status: Phase 1. Describes what the code in this repository does today.

## 1. Components

| Component | What it does |
| --- | --- |
| **Node** (`zt-node`) | Rust daemon on each device. Enrols, holds the control channel, owns one UDP socket and a TUN interface, verifies signed network maps and enforces their packet filter. |
| **Controller** (`zt-controller`) | Users, groups, devices, setup keys, access rules, admin roles and the audit trail in PostgreSQL. Compiles policy into one signed network map per device and pushes it over mutually authenticated TLS 1.3. Serves the admin API and console. |
| **Edge** (`zt-edge`, or embedded in the controller) | STUN responder and relay. Holds no keys and no policy; needs only the controller's public map key, so it can run alone in a DMZ. |

## 2. Identities and keys

Each node holds two X25519 key pairs and one Ed25519 key pair:

- **WireGuard key.** Used only by the WireGuard handshake. Its public half is
  the node's identifier on the relay.
- **Discovery ("disco") key.** Used only to seal discovery pings and pongs.
  Keeping it separate means a discovery bug can never expose WireGuard key
  material.
- **Identity key** (Ed25519). The key of the device's self-signed TLS client
  certificate on the control channel. The controller knows a device by it.

All three secrets are kept in one file with mode 0600 (`node.key` in the state
directory). On Linux with `--tpm`, the file holds a blob sealed to the
device's TPM 2.0 that no other machine can open (ADR 0003).

The controller has:

- a **TLS key** (ECDSA P-256, self-signed certificate) that devices pin by the
  SHA-256 of its SubjectPublicKeyInfo (`sha256/<base64>`), given to them out of
  band at enrolment;
- a **map key** (Ed25519) that signs network maps and relay tokens. Devices
  learn it at enrolment over the pinned channel and pin it too.

Each node has one overlay IPv4 address in `100.64.0.0/10`, allocated by the
controller at enrolment.

## 3. One UDP socket, four kinds of datagram

A node sends and receives everything on a single UDP socket (default port
41641). Sharing the socket is what makes NAT traversal work: the NAT mapping
that STUN discovers and that discovery pings open is the same mapping that
WireGuard then uses.

`zt_wire::classify` tells datagrams apart by their first bytes:

| Kind | Rule | Handled by |
| --- | --- | --- |
| WireGuard | byte 0 in 1..=4 and bytes 1..3 zero | WireGuard session of the peer |
| STUN | first two bits zero and magic cookie `0x2112A442` at bytes 4..7 | STUN client |
| ZenTrust frame | bytes 0..3 are `"ZTR"` + version `0x01`; byte 4 is the frame kind | see below |
| Anything else | | dropped silently |

ZenTrust frame kinds:

| Kind | Name | Direction | Layout after the 5-byte header |
| --- | --- | --- | --- |
| `0x01` | DISCO | node to node | `sender_disco_pub[32] nonce[24] ciphertext` |
| `0x02` | RELAY_REGISTER | node to relay | `node_wg_pub[32]` |
| `0x03` | RELAY_FORWARD | node to relay | `dst_wg_pub[32] wireguard_message` |
| `0x04` | RELAY_DELIVER | relay to node | `src_wg_pub[32] wireguard_message` |

## 4. Address discovery (STUN)

Nodes send an RFC 8489 Binding request to the edge every 10 seconds, and at
once when a direct path is lost. The edge answers with `XOR-MAPPED-ADDRESS`.
The node accepts a response only from the edge address and only with the
transaction id it last sent. A new reflexive address triggers a candidate
update to the coordinator.

## 5. Discovery messages

Plaintext, before sealing:

- `Ping`: `0x01 tx[12]`
- `Pong`: `0x02 tx[12] family(4|6) ip[4|16] port[2]` where the address is the
  source address the ping arrived from.

Sealing:

1. `shared = X25519(my_disco_secret, peer_disco_public)`. Reject if the result
   is not contributory (low-order point).
2. `key = BLAKE2s-256("zentrust disco v1" || shared || min(pubA, pubB) || max(pubA, pubB))`.
3. `ciphertext = XChaCha20-Poly1305(key, random 24-byte nonce, plaintext)`.

A receiver looks up the claimed sender key among its peers, then
authenticates. Frames from unknown senders, or that fail authentication, are
dropped without reply.

## 6. Path selection

Implemented in `zt_node::path::PathManager` as a sans-IO state machine.

| Rule | Value |
| --- | --- |
| Starting path | relay |
| Ping all candidates while no direct path is trusted | every 1 s |
| Ping the active direct address | every 2 s |
| Ping other candidates while direct | every 15 s |
| A direct path is trusted for | 6.5 s after its last valid pong |
| A pong is valid if it echoes a transaction id sent to that same address within | 5 s |
| Switch to another trusted address only if its round trip is below | two thirds of the current one |
| Learned (peer-reflexive) candidates expire after | 60 s without a ping from them |

Candidates are the peer's local interface addresses, its STUN reflexive
address, and any address a valid ping from that peer arrived from. Both peers
ping each other's candidates at the same time; the outbound pings open each
NAT for the other side's pings.

WireGuard messages that arrive directly are accepted only from an address that
has passed discovery for that peer. Messages through the relay are attributed
to the source key the relay states (section 7).

## 7. Relay

The relay keeps a table of node key to UDP source address, refreshed by
`RELAY_REGISTER` every 10 seconds and expiring after 45 seconds. On
`RELAY_FORWARD` it:

1. Looks up the sender's key **by the datagram's source address**, so a node
   cannot claim to be another registered node.
2. Checks that the payload is a WireGuard message.
3. Sends `RELAY_DELIVER` with the sender's key to the destination's registered
   address.

The relay never holds WireGuard keys. It sees ciphertext, sizes, timing and
the pair of node keys.

`RELAY_REGISTER` carries a **relay token**: the expiry (8 bytes, big-endian
Unix seconds) and an Ed25519 signature by the controller's map key over
`"zentrust relay token v1\0" || wg_key || expiry`. The relay verifies it with
the map key and refuses registrations without a valid, unexpired token, so
only enrolled devices can register, and only for their own WireGuard key.
Tokens come inside the network map and expire with it.

## 8. Control plane

ADR 0004 records the choices below.

### 8.1 Transport

HTTPS and WebSocket over TLS 1.3 only, rustls on ring. The device verifies
the controller by its pin and nothing else. The device always presents its
identity certificate; the TLS 1.3 handshake proves it holds the key.

### 8.2 Enrolment

`POST /v1/enrol` with JSON `{name, os, wg_key, disco_key, method, ...}` where
`method` is `setup_key` (with `key`) or `password` (with `username`,
`password`, `totp`). The identity key is taken from the TLS client
certificate, never from the body.

- Setup keys look like `ztsk_<id>_<secret>`; the controller stores
  SHA-256(secret), compares in constant time, and honours expiry, single use
  and revocation. Devices enrolled with one carry its tags and are approved.
- Users authenticate with an Argon2id password and a TOTP code (RFC 6238,
  SHA-1, 6 digits, 30 s, one step of drift, each code usable once). By
  default users must have TOTP to enrol. Five failures lock the account for
  15 minutes; enrolment and sign-in are also rate limited per source address.
  User devices are approved at once or wait for an administrator (a setting).

The answer carries the device id, overlay address and the map key.

### 8.3 Control channel

`GET /v1/connect` upgrades to a WebSocket. Only a certificate key that
belongs to an enrolled, unrevoked device may connect. Messages are JSON text
frames tagged by `type`:

- Device to controller: `hello` (protocol `zentrust/1`, client version, map
  serial held, candidate addresses), then `candidates` whenever they change.
- Controller to device: `map` (a signed network map), `endpoints` (candidate
  addresses of some peers), `pending` (not approved yet), `revoked`.

The controller pings every 25 s; a device that hears nothing for 70 s
reconnects with exponential backoff (1 s to 30 s, with jitter).

### 8.4 Network map

`{serial, issued_at, expires_at, device_id, overlay_ip, overlay_net, peers,
edges, relay_token}`. Each peer has `id, name, wg_key, disco_key, overlay_ip,
allowed_ips, outbound, inbound`; `outbound` and `inbound` are lists of
`{net, ports}` saying what this device may open towards the peer and what the
peer may open towards this device.

The map travels as `{body, sig}`: base64 of the JSON, and an Ed25519
signature by the map key over `"zentrust network map v1\0" || JSON`. The
device checks the signature before parsing, then that the map is for its own
device id, newer than the map it holds, and not expired. It caches the last
good map on disk, so a restart during a controller outage keeps working until
the map expires. At expiry the device drops every peer (fails closed).

The controller recompiles policy whenever something that can affect it
changes (rules, devices, users, groups, settings) and at least every minute,
and sends a new map only to devices whose map content changed or whose map has
used half its lifetime (default lifetime 12 hours). Candidate address changes
skip the map and go to the devices that hold the device as a peer.

### 8.5 Policy

Default deny. A rule `{src, dst, ports}` lets devices matched by `src` open
connections to devices matched by `dst`. Selectors are `*`, `group:NAME` (the
owning user's groups), `tag:NAME` (setup-key devices), `user:ID` and
`device:ID`. Ports are `any`, `icmp`, `tcp:N`, `tcp:N-M`, `udp:N`, `tcp:*`,
`udp:*`. Two devices appear in each other's maps only if some rule allows
traffic between them in at least one direction. Pending, revoked and
disabled-user devices appear in no map.

## 9. Data plane

- WireGuard protocol messages produced by `gotatun-noise` (ADR 0001), with
  persistent keepalive 25 s.
- Overlay MTU 1280: 60 bytes of WireGuard and UDP/IP overhead plus 37 bytes of
  relay header fit inside a 1500-byte underlay.
- Decrypted packets are trimmed to the IPv4 total length to remove WireGuard
  padding and delivered only if their source address is inside the sending
  peer's `allowed_ips`.
- Packets from the OS are sent only to an address that a peer's
  `allowed_ips` covers (longest prefix wins). Anything else is dropped.
- **Stateful filter, both ends.** An outbound packet passes if the peer's
  `outbound` list allows it or it belongs to an open flow; an inbound packet
  passes if the peer's `inbound` list allows it or it belongs to an open flow.
  A permitted packet opens a flow (protocol, both addresses, both ports; the
  ICMP echo id stands in for ports). ICMP errors pass only for a flow that
  exists. Flows idle out (TCP 2 h, 10 s after FIN or RST; UDP 2 min; ICMP
  30 s); at most 65,536 flows, after which new flows are refused. A new map
  closes flows that it no longer allows. Later IP fragments pass only under
  an `any` grant.
- IPv6 inside the overlay is not carried yet.

## 10. Measured behaviour (NAT lab)

`lab/nat-lab.sh` builds two NAT routers and a controller with its edge out of
Linux network namespaces. Both nodes enrol with a setup key and run with real
TUN interfaces under a `tag:lab -> tag:lab any` rule. Results on the
development container, 15 December 2026 (Phase 1 build, same as Phase 0):

| Scenario | Expected | Result |
| --- | --- | --- |
| Port-preserving NAT on both sides | direct path | direct, 5/5 overlay pings |
| Random port per destination on both sides (symmetric) | relay | relay, 5/5 overlay pings |
| Direct path blocked mid-session, then unblocked | relay, then direct | both transitions, 5/5 pings at each stage |
| NAT A reconnects with a new public IP | direct at the new address | direct at the new address, 5/5 pings |
