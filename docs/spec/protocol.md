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

### 4.1 Router port mapping

From 0.0.5 the node also asks its default gateway to forward a public UDP
port to its WireGuard port: PCP MAP (RFC 6887) first, then NAT-PMP
(RFC 6886), then UPnP IGD (SSDP discovery, `WANIPConnection` or
`WANPPPConnection`, `AddPortMapping`). The lease is two hours and is
renewed halfway; a clean stop removes it. A granted public address is one
more candidate, so a peer behind any NAT can reach the node directly even
when the node's own NAT picks a new port for every destination (where
STUN alone would leave the pair on the relay). UPnP is only followed to the
answering router's own private address over plain HTTP. Shared address
space (100.64.0.0/10) is never advertised. `zt-node up --port-mapping off`
turns it off; `pcp`, `nat-pmp` or `upnp` limits it to one protocol.

The controller can ask its router for a TCP port to the device API in the
same way. That is off by default and separate from the node's mapping
(8.3.1).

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

### 7.1 Relay over TLS, for networks that block UDP

Some networks let only TCP out (often only to port 443). A node that hears
no STUN answer from the edge for 25 seconds opens a WebSocket to
`/v1/relay` on the controller's device listener: the same TLS 1.3 connection
as the control channel (pinned controller key, device certificate,
post-quantum key exchange). Each binary message is one relay frame, exactly
as over UDP: `RELAY_REGISTER`, `RELAY_FORWARD` and `RELAY_DELIVER`. The
controller's embedded edge keeps one table for both, so a node on the stream
and a node on UDP reach each other.

On the stream the relay accepts a registration only for the WireGuard key of
the device that authenticated the TLS connection (and still checks the relay
token), at most one key per connection; the registration ends with the
connection, and a device revoked while connected is disconnected within 30
seconds. The node keeps sending STUN over UDP; once the edge answers again
it closes the stream and registers over UDP. While on the stream, direct
paths are still tried, so a network that blocks only the edge's port can
still go direct. The node reports `relay_transport` (`udp` or `tcp`) in its
status.

Both ends ping every 20 seconds, and either end treats the stream as dead
when nothing at all has arrived for 60 seconds, so a connection that a
network drops silently (no FIN or RST) is replaced within about a minute
instead of when TCP gives up. The control channel does the same after 70
seconds of silence (the controller pings every 25).

Where networks allow only port 443: the appliance firewall redirects TCP 443
to the device listener (8443), so devices can enrol with
`https://<appliance>` and use the control channel and the relay over TLS on
443 (appliances installed before 0.0.3 get the redirect when the controller
package is upgraded). A stand-alone `zt-edge` serves UDP only.

## 8. Control plane

ADR 0004 records the choices below.

### 8.1 Transport

HTTPS and WebSocket over TLS 1.3 only, rustls on ring. The device verifies
the controller by its pin and nothing else. The device always presents its
identity certificate; the TLS 1.3 handshake proves it holds the key.

Key exchange on the device listener is the hybrid **X25519MLKEM768** group
(code point 0x11EC) and nothing else: a client that offers only classical
groups is refused. ML-KEM-768 comes from RustCrypto's `ml-kem`, X25519 from
ring (ADR 0009). The admin listener prefers the same group and also accepts
X25519 for older browsers; current Chrome, Edge, Firefox and Safari choose
the hybrid group.

### 8.2 Enrolment

`POST /v1/enrol` with JSON `{name, os, wg_key, disco_key, method, ...}` where
`method` is `setup_key` (with `key`), `password` (with `username`,
`password`, `totp`) or `browser`. The identity key is taken from the TLS
client certificate, never from the body.

- Setup keys look like `ztsk_<id>_<secret>`; the controller stores
  SHA-256(secret), compares in constant time, and honours expiry, single use
  and revocation. Devices enrolled with one carry its tags and are approved.
  A key may name one network, which the device then joins as an approved
  member, or waits to join if the network cannot admit it, for example when
  its address pool is full. Deleting the network revokes the key.
- Users authenticate with an Argon2id password and a TOTP code (RFC 6238,
  SHA-1, 6 digits, 30 s, one step of drift, each code usable once). By
  default users must have TOTP to enrol. Five failures lock the account for
  15 minutes; enrolment and sign-in are also rate limited per source address.
  User devices are approved at once or wait for an administrator (a setting).
- `browser` is for people who sign in with SSO or a passkey and so have no
  password to type into a terminal. The controller answers `202` with
  `{code, expires_at}`: eight characters from a 32-letter alphabet without
  look-alikes (`ABCD-EFGH`, 40 bits), valid for 15 minutes, bound to the TLS
  identity key that asked. The person enters the code in the console, which
  shows the device's name, operating system and source address and asks
  them to confirm or refuse. Meanwhile the device polls `POST /v1/enrol/poll`
  over the same pinned TLS identity; once the code is claimed the poll
  returns the normal enrolment answer. Code lookups share the sign-in rate
  limit, so guessing is bounded per address, and a refused or expired code
  cannot be claimed.

The answer carries the device id, overlay address and the map key.

### 8.3 Control channel

`GET /v1/connect` upgrades to a WebSocket. Only a certificate key that
belongs to an enrolled, unrevoked device may connect. Messages are JSON text
frames tagged by `type`:

- Device to controller: `hello` (protocol `zentrust/1`, client version, map
  serial held, candidate addresses, routes it offers to serve), then
  `candidates` whenever they change and `posture` with check results (see
  8.6).
- Controller to device: `map` (a signed network map), `endpoints` (candidate
  addresses of some peers), `pending` (not approved yet), `revoked`.

The controller pings every 25 s; a device that hears nothing for 70 s
reconnects with exponential backoff (1 s to 30 s, with jitter).
A controller from 0.0.65 closes the connection of a device that has sent
nothing, not even an answer to a ping, for 90 s.

#### 8.3.1 Direct and carried connections

A Windows Connect device is enrolled with a loopback address, behind which
a bridge carries the TLS connection to a gateway. From 0.0.65 the map may
carry `controller_endpoints`: up to four `{kind, addr}` with `kind` `lan` or
`wan`, the addresses of the device API itself. The field is absent when
there are none, and only approved devices with client 0.0.65 or later get
it. A device uses an entry only while that map is valid, only if a `lan`
address is private (RFC 1918) and a `wan` address is public, and not if the
address or the route to it lies in one of its own overlay networks.

The device starts with `lan`, adds `wan` after 250 ms and the bridge after
800 ms, and uses the first connection on which the pinned TLS 1.3 handshake
succeeds. Every attempt is a new handshake with the same controller pin and
device certificate. No bytes of one connection are sent on another. Keepalive
is every 4 s (silent for 13 s: dead) on a direct connection and every 6 s
(20 s) through the bridge. While a better path exists the device checks it
every 10 s with a TLS handshake and `GET /v1/health`. It moves after three
successes in a row, or after one if that address never failed before. It
completes the WebSocket upgrade of the new connection before it stops using
the old one, sends `hello` only then, and closes the old one when the new one
has answered. A failed address waits 15 s to 2 min, one that broke within two
minutes of use 30 s to 15 min, and one with another key 5 min to 1 h, twice
as long each time. A change of the local network clears these waits. A new
or withdrawn address is acted on after a random time of up to 3 s, an expired
one at once.

The relay over TLS (4.1) uses the way of the control connection, or the
bridge where that way accepts no new connection, and follows when the control
connection moves.

The device reports its path in `links` as `control`: `{path, gateway, rtt_us,
since, fallback}`. The controller also judges the path itself, from the
address of its own socket: a loopback peer came through the gateway
connector. `GET /api/v1/connectivity` returns both.

### 8.4 Network map

`{serial, issued_at, expires_at, device_id, overlay_ip, overlay_net, peers,
edges, relay_token, posture, posture_interval_secs, dns}`. Each peer has `id,
name, wg_key, disco_key, overlay_ip, allowed_ips, outbound, inbound`;
`outbound` and `inbound` are lists of `{net, ports, until?}` saying what this
device may open towards the peer and what the peer may open towards this
device. `net` is the peer's own address or, for a gateway, a network behind
it; `allowed_ips` then includes that network. `until` (Unix seconds) ends a
grant that comes from a time window or a just-in-time approval: the device
drops the grant at that moment by itself, and closes its flows, even if it
cannot reach the controller. `posture` lists the checks the device must run
(8.6) and `dns` the names it may resolve (8.7).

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

A device's access may have an end. Every map of that device carries it as
`access_until` (Unix seconds). From then on the device appears in no other
map and is sent a map without peers, followed by `pending`, which clients
that do not know the field show as waiting for approval. A client that knows
it also drops its peers by itself at that time. Renewing sends a full map.

Destinations may also be IPv4 networks (`10.20.0.0/16`) served by a gateway
(8.8); sources may not. A rule has these further fields:

- `action`: `allow` (the default) or `isolate`. An isolation rule blocks all
  traffic between devices that its sources and destinations match, in both
  directions, and wins over every allow rule. It works on devices only.
- `valid_from`, `valid_until`: the rule applies only between these times.
- `schedule`: `{tz, windows: [{days, start, end}]}` with an IANA time zone,
  days `mon` to `sun`, and `HH:MM` times (`end` may be `24:00`). Windows on
  consecutive days that touch merge, so a night shift crosses midnight.
  Daylight saving changes follow the zone's rules. The controller compiles
  the rule only while a window is open and stamps grants with `until` set to
  the window's close; it wakes up at the next opening or closing.
- `require_posture`: names of posture checks the *source* device must pass.
- `src_when`, `dst_when` (allow rules only): conditions on the source and the
  destination device. A condition is one of `{health: {least, network?}}`
  (`least` is `healthy` or `at_risk`; a global rule without `network` asks
  every network that judges the device), `{posture: {check}}`,
  `{os: {platforms}}`, `{client: {at_least}}` and
  `{checked_in: {within_minutes}}`, or a group `{all: [...]}` or
  `{any: [...]}` that may hold one more level of groups, 16 conditions at
  most. What the controller does not know about a device counts as not met.
  A rule with an IPv4 network destination takes no `dst_when`. Devices are
  sent only the resulting grants, never the conditions.
- `object:ID` in `src`, `dst` or `ports` names a reusable list of devices
  (selectors), addresses (IPv4 networks, destinations only) or services
  (ports). The controller puts the members in its place whenever it compiles
  policy. An object in use cannot be deleted; should one be missing all the
  same, an allow rule loses that part and a deny or isolation rule covers
  everything there. Devices never see objects.
- `remediation`: the rule also applies to quarantined devices (on either
  side), for patch, update and antivirus servers.
- `requestable` and `max_request_minutes`: the rule grants nothing by itself.
  A user its sources match asks for it in the console with a reason and a
  duration; another administrator with the policy role approves or denies
  it (nobody approves their own request). An approved request compiles the
  rule for that user's devices only, with `until` at the approved end; the
  user or an administrator can end it early. The setting
  `max_request_minutes` caps every request.

**Rule sets.** The global section and each network's rules, with the
network's default, form a rule set. Besides changing one rule at a time, an
administrator can edit a set as a draft, which applies nothing. A review
compiles the policy with the draft, lists what each device gains and loses
and runs the saved access tests; publishing replaces the set in one
transaction, and is refused if the live rules changed since the review, or if
a test fails and the administrator does not insist (which the audit log
records). Every change leaves a version, of which the newest 50 are kept, and
going back to one is reviewed and published the same way. A version holds the
references to objects, not their members. An access test names a source, a
destination, a service and the expected answer; it passes when every device
pair it names at that moment gets that answer, apart from allowed pairs that
only quarantine, a rule's condition or an offline gateway holds back.

### 8.6 Device posture

The map lists checks as `{name, kind, ...}`. Kinds are `client_version`
(`min`), `os_version` (`min_windows_build`, `min_linux_kernel`), `firewall`,
`disk_encryption`, `process` (`names`, at least one running) and `file`
(`path`, optional `sha256`). Checks can be limited to platforms.

Clients from 0.0.4 also run:

| Kind | Fields | Windows | Linux | macOS |
| --- | --- | --- | --- | --- |
| `screen_lock` | optional `max_idle_minutes` | machine inactivity limit (`InactivityTimeoutSecs` policy) | GNOME `lock-enabled` and `idle-delay` plus `lock-delay` of every user with a graphical session; no graphical session passes | managed `com.apple.screensaver` profile (`askForPassword`, `idleTime`) |
| `secure_boot` | | `UEFISecureBootEnabled` | `SecureBoot` EFI variable | not run |
| `tpm` | | enabled TPM with spec 2.0 (`Win32_Tpm`) | `/sys/class/tpm/tpm0` major version 2 | not run |
| `domain` | optional `domain` | Active Directory (`Win32_ComputerSystem`) or Entra ID (`dsregcmd`, tenant name) | `realm list`, else `domains` in sssd.conf | `dsconfigad -show` |
| `registry` | `key` under HKLM, `value`, optional `equals` | `reg query`; DWORD and QWORD compare as numbers, text without case | not run | not run |

Clients from 0.0.13 also run:

| Kind | Fields | Windows | Linux | macOS |
| --- | --- | --- | --- | --- |
| `device_certificate` | `ca_pem`; `path` and optional `key_path` for Linux and macOS | a certificate in `LocalMachine\My` with its private key, chaining to `ca_pem` (intermediates from `LocalMachine\CA`) | the certificate at `path` (intermediates may follow it), chaining to `ca_pem`; with `key_path`, the key must sign what the certificate verifies | as Linux |
| `mdm` | optional `provider` (Windows) | a GUID subkey of `HKLM\SOFTWARE\Microsoft\Enrollments` with `EnrollmentState` 1 and a `ProviderID` containing `provider` (Intune is `MS DM Server`) | not run | `profiles status -type enrollment` says `MDM enrollment: Yes` |

A device certificate passes when it is valid now, chains to one of the CA
certificates in `ca_pem` (an intermediate CA is enough) and allows client
authentication (or names no extended key usage). It is checked by
`rustls-webpki`; revocation is not checked.

The administrator API refuses `secure_boot` and `tpm` unless the platforms
are Windows, Linux or both, `registry` unless they are just Windows, `mdm`
unless they are Windows, macOS or both (just Windows with a `provider`),
and `device_certificate` without a `path` unless they are just Windows, so
such a check never lands on a device that cannot run it.

A map must only hold kinds the client knows: clients before 0.0.4 fail to
read a map with a newer kind and would reconnect in a loop. The controller
therefore leaves a kind out of a device's map when the device's reported
`client_version` is older than the kind's first version (or unknown), and
counts the check as failing for that device, with a reason such as
`client 0.0.3 cannot run secure_boot checks; needs 0.0.4`. From 0.0.4 a
client reads a kind it does not know as `unsupported` and reports it
failed, so later kinds cannot break it either. The device
runs them when it connects, when a new map changes the checks, and every
`posture_interval_secs`
(30 s to 1 hour, default 5 minutes) and sends `{type: "posture", results:
[{name, ok, detail}]}`. Results older than three intervals plus a minute
count as failing.

A device that fails a check marked *required* is quarantined: only
remediation rules apply to it until it passes. Administrators can also
quarantine a device by hand, with a reason; that lasts until they release
it. Posture is reported by the device itself, so it keeps honest devices
honest and catches drift; it does not stop a device whose owner has root and
a modified client (threat model T27).

### 8.7 Private DNS

When DNS is on, each node answers queries for names under the mesh domain
(default `zt.internal`) at `100.100.100.100:53` inside its own tunnel
interface. The address is reserved and never given to a device. The map
carries only the names of peers this device may reach, so a device cannot
list the rest of the network: a name it may not reach answers `NXDOMAIN`
exactly like a name that does not exist. Names are the device name in lower
case with runs of other characters turned into one `-` (at most 48
characters); clashes get `-2`, `-3` and so on by enrolment order, so a name
never moves to another device. The node points the operating system at this
resolver for the mesh domain only (systemd-resolved on Linux, an NRPT rule
on Windows); other queries are untouched, and any that reach this resolver
get `REFUSED`.

### 8.8 Gateways

A node started with `--advertise-route 10.20.0.0/16` offers that network.
The offer does nothing until an administrator approves the route for that
device (networks must be /8 or longer and must not overlap the overlay).
Rules then name the network as a destination. When several devices serve a
network the controller prefers one that is connected and healthy, then a
route scoped to one of the source's networks, then the administrator's
priority, then the lowest id; a gateway that is quarantined serves no one.
When routes of different size cover the same address, the most specific one
carries it. A gateway is never sent to another gateway for a network it
serves itself. On Linux the gateway
enables forwarding and adds an nftables table `zentrust_gw` that accepts
forwarding from the tunnel to the approved networks and masquerades it, so
hosts behind the gateway need no route back. Only packets that passed the
gateway node's own policy filter reach its tunnel interface, so the
forwarding rule never widens what the policy allows.

**Checks behind a gateway.** A connected gateway can still lose the network
it serves. An administrator may name a target inside a route; the map then
carries `route_checks` for that gateway: `{interval_secs, checks: [{prefix,
target, port?}]}`. The gateway connects to the TCP port, or pings the target
when there is none, and answers with a `route_checks` message holding one
result per check (`ok`, `rtt_ms`, `detail`). A refused connection counts as
an answer. It checks only targets inside a route it offers itself, whatever
the map says, refuses its own address, and on Linux binds the check to the
interface the route table names without the tunnel, so another gateway cannot
answer for it. The first result decides at once; later three in a row change
the verdict. A gateway whose target does not answer ranks behind every
gateway that works, but ahead of one that is not connected. Results older
than 90 seconds are dropped and then say nothing. A controller sends the
field only when a check is set, and a client sends the message only when its
map has the field, so either side may be older.

**Exit gateways.** A device that advertises `0.0.0.0/0` and has it approved
is an exit gateway: it carries internet traffic for devices that choose it.
The policy treats it apart from ordinary gateways:

- A rule reaches an exit gateway only when it names exactly
  `net:0.0.0.0/0`. Rules for narrower networks never fall back to an exit.
- `0.0.0.0/0` in a grant, a peer's allowed addresses or a node's routes
  means the public internet only. It never covers private (RFC 1918),
  shared (100.64.0.0/10, where the overlay lives), loopback, link-local,
  multicast or reserved addresses. So an internet grant opens neither the
  exit gateway itself, nor other devices, nor the networks around the
  gateway; and an exit cannot pass off a private source address as an
  internet reply.
- A client uses an exit only when started with `--exit-node NAME`, and only
  while that device is in its map; `exit_via` in the status shows it. Other
  devices that see the exit in their map ignore its default route.

On Linux the client then marks its own UDP and control sockets with fwmark
`0x5a54` and adds policy routing rules: marked packets use the main table
(the tunnel and the controller stay on the physical network), routes more
specific than the default stay in the main table (the local LAN stays
local), and everything else goes to table 5274, whose default route is the
tunnel. IPv6 gets an unreachable default in the same table, so IPv6 cannot
leak around the exit (on kernels without IPv6 these rules are skipped). If
the rules cannot be added, the client refuses to start. If the exit goes away, internet traffic stops rather
than leaving unprotected (fail closed); restarting without `--exit-node`
removes the rules. With `--kill-switch` the rules stay after the client
stops and table 5274 keeps an unreachable default (metric 1000000), so
internet traffic stops rather than falling back to the local router while
the client is down ([Linux client](../operations/linux-client.md)). Exit gateways themselves forward and masquerade like
other gateways, with an extra nftables rule that drops forwarding to
private and reserved ranges. Windows exit clients route the internet
through the tunnel with two half routes on the tunnel adapter and pin the
node's own sockets to the physical interface (`IP_UNICAST_IF`)
([Windows and macOS clients](../operations/windows-and-macos-clients.md)).
macOS exit clients are future work; the gateway side is Linux only, as for
other gateways.

### 8.9 Network lock

The map carries the lock chain (`lock`, oldest first) and each peer's
`lock_sig` (signer and Ed25519 signature over `"zentrust network lock device
v1\0" | WireGuard key | discovery key`). A lock update signs `"zentrust
network lock update v1\0" | version (u64 BE) | key count (u16 BE) | keys`.
Devices apply the chain to the state they hold (trust on first use for the
genesis), store it, and drop peers whose signature does not verify under
the current keys. Admin API: `GET /api/lock`, `POST /api/lock/updates`,
`POST /api/lock/signatures` (owner). ADR 0010.

### 8.10 Lockdown required by the appliance

Settings `lockdown_lan` and `lockdown_kill_switch` list device selectors
(`*`, `group:`, `tag:`, `user:`, `device:`). A device that matches gets
`lockdown: {lan, kill_switch}` in its map; the field is absent when nothing
is required, so other devices' maps keep their earlier shape and older
clients, which ignore unknown fields, are unaffected. The client applies
the stricter of the map and its local settings (`--lan-lockdown`,
`--kill-switch`): an administrator can require lockdown but never relax
what the device's owner turned on. When a later map no longer carries it,
the client returns to its local settings.

## 9. Data plane

- WireGuard protocol messages produced by `gotatun-noise` (ADR 0001), with
  persistent keepalive 25 s.
- **Post-quantum pre-shared key** in every WireGuard handshake (ADR 0009).
  For each pair, the peer with the lower WireGuard key (the leader) sends
  `PqInit {id (8), ML-KEM-768 encapsulation key (1184)}` as a sealed
  discovery message, over the direct path or through the relay; the other
  answers `PqReply {id, ciphertext (1088)}`. Both set
  `BLAKE2s("zentrust pq psk v1" | id | ML-KEM secret | lower WG key | higher
  WG key)` as the pre-shared key for the next handshake. The leader resends
  every second until answered and renews every 5 minutes with fresh keys; a
  follower without a key (after a restart) sends an init, which prompts the
  leader to run a fresh exchange. A new peer's tunnel starts with a random
  key that the other side does not know, so no session is set up before the
  exchange completes; the leader then starts a handshake at once.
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
- **LAN lockdown and kill switch** (Linux, optional). `--lan-lockdown`
  installs nftables table `inet zentrust_lockdown`, which refuses private,
  shared, link-local and multicast destinations and sources outside the
  tunnel, except packets of the client's own sockets (fwmark `0x5a54`,
  copied to the conntrack mark), the WireGuard port, DHCP, IPv6 neighbour
  discovery and DNS to local resolvers. `--kill-switch` adds an
  `unreachable` route (metric 1000000) for the overlay, the mesh resolver
  and each network routed through the mesh, saved in `kill-switch.json`
  and restored at boot. See the [Linux client](../operations/linux-client.md).

## 10. Controller integrations

- **Single sign-on** to the console with OpenID Connect: authorisation code
  flow with PKCE (S256), a `state` kept hashed and bound to a SameSite=Lax
  cookie, and a nonce. ID tokens are checked for
  signature (RS256, ES256 or EdDSA, with the key type matched to the
  algorithm, so algorithm confusion is impossible), issuer, audience,
  authorised party, expiry, issue time and nonce. Keys come from the
  provider's JWKS over HTTPS and are refetched once when an unknown key id
  appears. The `state` lives 10 minutes. Users are matched by a configured claim; groups can be synced
  from a claim into existing ZenTrust groups. TOTP is still asked after SSO
  unless the administrator says the provider enforces MFA. ADR 0005.
- **Passkeys** (WebAuthn) for console sign-in: ES256 or EdDSA credentials,
  user verification required, discoverable credentials, attestation `none`.
  The controller checks the RP id hash, origin, challenge (single use,
  5 minutes), flags and signature counter. A passkey counts as both factors.
  The RP id is the host of the configured console URL. ADR 0005.
- **SIEM**: every audit entry is sent, in order and without gaps, as RFC 5424
  syslog with RFC 6587 octet counting over TCP or TLS (verified against a
  configured CA). The position is stored, so a collector outage delays
  entries but loses none. With `flows` on, rows of the flow log follow with
  the message id `flow`; rows pruned before they were sent are lost.

## 11. Measured behaviour (NAT lab)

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
| NAT A drops all UDP (16 December 2026) | relay over TLS, then UDP and direct when UDP returns | relay over TLS after 26 s, 5/5 pings; back on UDP 5 s after it returned, then direct, 5/5 pings |
