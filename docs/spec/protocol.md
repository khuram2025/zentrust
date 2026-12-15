# ZenTrust protocol specification (Phase 0)

Status: draft for Phase 0. Describes what the code in this repository does
today, and marks every place where Phase 1 changes it.

## 1. Components

| Component | Phase 0 | Phase 1 and later |
| --- | --- | --- |
| **Node** (`zt-node`) | Rust daemon on each device. Owns one UDP socket and a TUN interface. | Same core, plus policy enforcement, posture reporting, signed map verification. |
| **Edge** (`zt-edge`) | STUN responder, relay, and a signalling service that shares every node with every node. | STUN and relay stay here and can run in a DMZ. Signalling moves into the controller. |
| **Controller** | Not present. | Identity, policy, signed network maps over mutually authenticated TLS 1.3. |

## 2. Identities and keys

Each node holds two X25519 key pairs:

- **WireGuard key.** Used only by the WireGuard handshake. Its public half is
  the node's identifier on the relay.
- **Discovery ("disco") key.** Used only to seal discovery pings and pongs.
  Keeping it separate means a discovery bug can never expose WireGuard key
  material.

Both secrets are kept in one file with mode 0600 (`zt-node --key-file`). On
Linux with `--tpm`, the file holds a blob sealed to the device's TPM 2.0 that
no other machine can open (ADR 0003).

Each node has one overlay IPv4 address in `100.64.0.0/10`. Phase 0 takes it
from the command line; Phase 1 has the controller allocate it.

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

Phase 0 gap: `RELAY_REGISTER` is not authenticated, so anyone who can reach the
relay can bind a victim's key to their own address and receive (but not read)
that victim's relayed traffic. Phase 1 closes this with a relay token issued by
the controller and a signature over the registration.

## 8. Signalling (Phase 0 only)

Newline-delimited JSON over TCP port 7000.

- Node to coordinator: `{"type":"hello","node":{...}}` once, then
  `{"type":"candidates","candidates":[...]}` when its candidates change.
- Coordinator to node: `{"type":"peers","peers":[...]}` with every other
  connected node, after any change.

`node` carries `name`, `wg_key`, `disco_key` (base64), `overlay_ip` and
`candidates`. Phase 0 signalling has no authentication or policy: every node
sees every node. Phase 1 replaces it with the controller's signed,
policy-filtered network map over mutually authenticated TLS 1.3.

## 9. Data plane

- WireGuard protocol messages produced by `gotatun-noise` (ADR 0001), with
  persistent keepalive 25 s.
- Overlay MTU 1280: 60 bytes of WireGuard and UDP/IP overhead plus 37 bytes of
  relay header fit inside a 1500-byte underlay.
- Decrypted packets are delivered only if their IPv4 source address is the
  sending peer's overlay address, and are trimmed to the IPv4 total length to
  remove WireGuard padding.
- Packets from the OS are sent only to an overlay address that belongs to a
  known peer. Anything else is dropped. IPv6 inside the overlay is Phase 1.

## 10. Measured behaviour (Phase 0 lab)

`lab/nat-lab.sh` builds two NAT routers and an edge out of Linux network
namespaces. Results on the development container, 15 December 2026:

| Scenario | Expected | Result |
| --- | --- | --- |
| Port-preserving NAT on both sides | direct path | direct, 5/5 overlay pings |
| Random port per destination on both sides (symmetric) | relay | relay, 5/5 overlay pings |
| Direct path blocked mid-session, then unblocked | relay, then direct | both transitions, 5/5 pings at each stage |
| NAT A reconnects with a new public IP | direct at the new address | direct at the new address, 5/5 pings |
