# ZenTrust threat model

Status: draft. Revisit at every phase gate. "Status" says where each control
stands in this repository today.

## Assets

| Asset | Why it matters |
| --- | --- |
| Device WireGuard and discovery secrets | Whoever holds them is that device on the mesh. |
| Controller signing keys (Phase 1) | Whoever holds them decides who may talk to whom. |
| Traffic inside the overlay | Customer data. |
| Network map: who exists, where they are, what they may reach | Reconnaissance value; integrity decides access. |
| Audit log (Phase 2) | Evidence; must survive an attacker who reaches the appliance. |

## Trust boundaries

1. Between devices: each device trusts only peers the controller lists, and
   only for the overlay address the controller assigned them.
2. Between a device and the relay: the relay is **untrusted** for
   confidentiality and integrity. It is trusted only to forward.
3. Between a device and the controller: the controller is trusted for policy.
   Network lock (Phase 4) removes its power to add devices on its own.
4. Between the local user and the node daemon (Phase 1): the daemon runs
   privileged; the tray app and CLI do not.

## Adversaries

- **On-path network attacker** (coffee-shop Wi-Fi, ISP): can read, drop,
  replay, inject and reorder underlay packets.
- **Malicious or compromised relay.**
- **Compromised or rogue device** already on the mesh.
- **Thief** with a powered-off or locked laptop.
- **Local unprivileged user** on a device.
- **Attacker with access to the appliance** (Phase 1 onward).

## Threats and controls

| # | Threat | Control | Status |
| --- | --- | --- | --- |
| T1 | On-path attacker reads or alters overlay traffic | WireGuard (ChaCha20-Poly1305, forward secrecy, replay window) | Done |
| T2 | On-path attacker forges discovery to redirect traffic | Pings and pongs sealed with per-pair keys; a pong counts only with a fresh transaction id sent to that address; WireGuard still authenticates every data packet | Done |
| T3 | Attacker replays an old pong to keep a dead path alive | Transaction ids are single use and expire in 5 s | Done |
| T4 | Relay reads or alters traffic | Relay sees only WireGuard ciphertext | Done |
| T5 | Relay client claims another node's identity when forwarding | Relay derives the sender from the registered source address | Done |
| T6 | Anyone re-registers a victim's key on the relay to capture its relayed ciphertext (denial of service) | Registrations need a relay token signed by the controller for that WireGuard key | Done (Phase 1) |
| T7 | Rogue peer sends packets with another peer's overlay source address | Receiver drops packets whose source is not the sender's assigned address | Done |
| T8 | Node is tricked into sending overlay traffic to an unknown destination | Only addresses of listed peers are routed; others dropped | Done |
| T9 | Any node can join and see every other node | Enrolment needs a setup key or a user's password and TOTP; the control channel is mutually authenticated TLS 1.3 with a pinned controller key; each device gets only the peers policy allows, in a map signed with a pinned key | Done (Phase 1). Phase 2 adds SSO and browser enrolment by a short code that a signed-in user must confirm |
| T10 | Stolen or copied device key file | Mode 0600 enforced; world-readable key files are refused. With `--tpm`, the file is sealed to the device's TPM and useless elsewhere: TSS on Linux (ADR 0003), a TPM-resident CNG key on Windows, where the installer turns it on by default and the state folder is SYSTEM and Administrators only (ADR 0008) | Done on Linux and Windows (Phase 3); macOS Secure Enclave in Phase 4 |
| T11 | Recorded traffic decrypted later by a quantum computer | Every WireGuard handshake mixes in a pre-shared key agreed through ML-KEM-768 and renewed every 5 minutes; no tunnel runs without one. The control channel uses hybrid X25519MLKEM768 TLS only (ADR 0009) | Done (Phase 4) |
| T12 | Denial of service with handshake floods | WireGuard cookie mechanism and per-device rate limiter (`gotatun-noise`) | Done in the library; load test in Phase 1 |
| T13 | Malformed packets crash the parser | Rust with `unsafe_code = "forbid"` in all our crates; parsers return `None` on bad input and are unit-tested with malformed cases | Done. Every parser of untrusted bytes is fuzzed with libFuzzer (`fuzz/`): one minute per target on every pull request, ten minutes nightly; parsers private to their module have random-input tests |
| T14 | Malicious dependency | Licence, advisory and source checks with `cargo deny` in CI; lockfile committed; toolchain pinned | Done. Phase 3: release manifests signed with an offline key that clients have built in (ADR 0007); OS code signing needs certificates from outside parties |
| T15 | Local unprivileged user controls the daemon | The local control socket (`/run/zentrust/node.sock`, 0660, group `zentrust-users`, in a 0750 directory) is refused by the kernel to everyone else, and the node checks the caller's credentials again; on Windows a named pipe that refuses remote clients and gives write access only to SYSTEM and Administrators. Only read-only requests exist; requests are size- and time-limited (lesson from NetBird GHSA-qcpp-8vwj-hhwr) | Done (Phase 3) |
| T16 | Coordinator learns all device addresses | Inherent to coordination; candidate addresses are kept in memory only | Phase 2 review |
| T17 | Lateral movement from a compromised device | Default deny; peers only by rule; stateful filter on both ends, so a tampered client cannot open what its peer's map forbids; ICMP errors pass only for a known flow and only towards the host that sent the packet they are about; one-click revoke reaches peers in under 3 s (tested) | Done (Phase 1). Phase 2 adds isolation rules, quarantine by hand or by failing posture, and time-limited grants |
| T18 | Forged or replayed network map | Ed25519 signature with a pinned key and a purpose prefix; device id, serial and expiry checked before use | Done (Phase 1) |
| T19 | Controller unreachable for a long time | Cached map keeps working until expiry, then the device drops every peer | Done (Phase 1) |
| T20 | Admin account takeover | Argon2id passwords (12 characters minimum by default; an owner may lower it to 8), TOTP for every console user by default (an owner may make console MFA optional, in a console session or as root on the appliance, audited; users who have an authenticator still need it, and turning MFA on again applies to open sessions at once — with it off, a stolen password is enough, so it is meant for closed labs only), single-use codes (also when two sign-ins race), lockout after 5 failed passwords or codes on every sign-in path (counted by the database, so parallel guesses all count), per-address rate limits (per /64 for IPv6, where one host holds many addresses), sessions in HttpOnly Secure SameSite=Strict cookies with idle and absolute timeouts, roles with least privilege, at least one owner always kept | Done (Phase 1). Phase 2 adds passkeys (phishing resistant) and OIDC SSO. Optional two-person approval: with it on, rule and posture changes wait for a second owner or policy admin, so one taken-over account or API token cannot open access alone (src/changes.rs) |
| T21 | Cross-site request forgery and script injection in the console | Every state change needs a custom header a cross-site page cannot send; strict CSP (no inline script or style), frame-ancestors none, nosniff, no-referrer, HSTS | Done (Phase 1) |
| T22 | Insider covers their tracks | Audit trail hash-chained in PostgreSQL and copied to the system log; `verify` finds the first altered entry | Done (Phase 1). Phase 2 forwards every entry to a SIEM over TLS, in order, so an attacker who later takes the controller cannot erase what was already sent |
| T23 | Compromised controller admits a rogue device | Network lock: with it on, devices accept only peers signed by administrators' lock keys, which never touch the controller; lock changes must be signed by a trusted key (ADR 0010) | Done (Phase 4), opt-in |
| T24 | Setup key leaks | Keys expire (at most 90 days), single use by default, revocable, stored hashed, shown once | Done (Phase 1) |
| T25 | Standing access stays open long after it is needed | Rules can have start and end times and weekly hours; just-in-time rules grant nothing until a request with a reason is approved by someone else; grants carry their end time to the device, which drops them on time even if it is cut off from the controller | Done (Phase 2) |
| T26 | Phished console password and TOTP code | Passkeys are bound to the console's host name, need user verification and are checked for origin, challenge and signature counter; SSO lets the identity provider apply its own phishing-resistant methods | Done (Phase 2) |
| T27 | Device lies about its health | Client checks are self-reported. They catch drift on honest devices (firewall off, EDR stopped, old OS) and a stale report counts as failing, but a user with root and a modified client can report anything. Two kinds the controller judges itself close part of the gap: `source_network` (the address the controller's own socket sees) and `external` (attributes an EDR or MDM server reports through the API, with an age limit). Rules that matter should require one of these beside the client checks. Hardware-backed attestation (TPM quotes) is the stronger control | Partly. Server-judged checks done; attestation is future work |
| T28 | Forged ID token or key confusion in SSO | Signature checked with the key type the algorithm requires (no `none`, no HMAC), issuer, audience, authorised party, expiry, nonce; PKCE and hashed single-use state; JWKS only over HTTPS; an account is linked to the provider's subject on its first SSO sign-in, so a different provider account that later carries the same username claim is refused; `amr` counts as MFA only with `mfa` or two different methods | Done (Phase 2); external review needed (hand-written verifier, ADR 0005) |
| T29 | Someone else's device is enrolled by tricking a user into entering its code | The console shows the device's name, OS and source address and asks for confirmation; codes expire in 15 minutes, are single use, rate limited, and bound to the device key that asked; the device appears under the user's name in the audit trail | Done (Phase 2) |
| T30 | Gateway exposes a whole network | Routes do nothing until an administrator approves them per device; traffic to the network still needs a rule; the gateway only forwards packets its own policy filter accepted; quarantined gateways serve no one | Done (Phase 2) |
| T32 | Malicious update pushed to every device | Devices accept only releases signed by release keys compiled into them, for their own product and platform, newer than what runs, with matching hash and size; the controller only stores and offers; in that platform's installer kind; installing happens in a separate root unit that checks everything again and installs a private copy of the checked file, so the client service that staged it cannot swap it before the install (ADR 0007) | Done (Phase 3) |
| T33 | Stolen appliance disk or copied backup reveals the controller's keys | Disk encrypted with LUKS, unlocked by the TPM only while the boot chain is unchanged; controller keys sealed to the TPM, so a copied state directory is useless elsewhere | Done (Phase 3) |
| T31 | Private DNS leaks the device inventory | Each device only gets the names of peers it may reach; other names answer NXDOMAIN | Done (Phase 2) |
| T34 | Leaked automation credential | API tokens are made only by an owner in an MFA console session (never by another token), carry their own least-privilege role, expire within a year, are stored hashed and shown once, carry a `ztk_` prefix for secret scanners, cannot use personal endpoints, stop working when their creator is disabled or no longer an owner, and every change made with one is audited under its name | Done (Phase 4). IP allow-lists for tokens are future work |
| T35 | Exit gateway used to reach private networks, or to spoof replies | `0.0.0.0/0` grants and routes cover public addresses only (never RFC 1918, the overlay, loopback, link-local, multicast or reserved), in the policy filter on both ends and again in the gateway's nftables rules; clients fail closed if the exit goes away | Done (Phase 4) |
| T36 | A router port mapping exposes the client to the internet | The mapped port reaches only the WireGuard socket, which answers nothing but sealed discovery messages from known peer keys and WireGuard handshakes (cookie-protected); the lease lasts two hours and a clean stop removes it; UPnP is followed only to the answering router's own private address; on Windows the firewall rule covers `zt-node.exe` and UDP only; `--port-mapping off` for networks that forbid it | Done (0.0.5) |
| T36 | A device on a UDP-blocking network is cut off, or the relay over TLS is abused | The relay over TLS uses the device listener's pinned, mutually authenticated, post-quantum TLS; a connection may register only the WireGuard key of the device that authenticated it, one key per connection, with a valid relay token; revoked devices are refused and dropped within 30 s; the stream carries the same opaque WireGuard and sealed discovery frames, queue-bounded (excess dropped) | Done (lab candidate). Load and abuse limits per connection to be measured |
| T37 | A forged or stale controller address sends devices to an impostor, or makes them connect to chosen hosts | Direct addresses come only from the signed map and end with it (the bridge may in addition use one public address that the operator entered in the authenticated directory). At most four; private, public and overlay ranges are checked again on the device. The pinned handshake must succeed before the device sends its certificate or any data; a wrong key is held back for at least five minutes on the same network. Tests cover an impostor, another map key, an expired map and unsafe addresses | Done (0.0.65) |
| T38 | A direct path is used to get around policy, or losing it stops enforcement | The path changes neither identity nor policy: the same certificate, approval, map signature, posture and revocation apply, and a device that cannot connect fails closed when its map expires. Direct addresses are withheld when the registration or license has ended | Done (0.0.65) |
| T39 | A router port for the controller exposes it to the internet | Off by default, set by an owner and audited; only the device API port, never the console; UPnP only from the default gateway; given back when switched off, and by the end of the two-hour lease after a stop (a UPnP router with only permanent leases keeps it); not announced behind a second router or shared address space. The listener needs the hybrid TLS group and rate limits enrolment and sign-in per address | Done (0.0.65). The port is as reachable as one forwarded by hand |

## Residual risks

- T11: the ML-KEM exchange between peers is authenticated by the classical
  discovery seal (X25519), so a quantum attacker who is active during the
  exchange, not just recording, could still intercept it. Recorded traffic
  is protected. Signatures (map key, release key, device identities) are
  Ed25519; moving them to ML-DSA waits for library and hardware support.

- T15: the control socket only answers read-only requests today. Any
  future request that changes state (a tray app's "disconnect") must be
  limited to root or Administrators, not the zentrust-users group.
- T10: on macOS the key file is protected by file permissions only until the
  signed macOS release can use the Secure Enclave.
- T23: the network lock is opt-in and trusts its first state on first use;
  a compromised controller can still deny service or change policy between
  signed devices.
- T27: client posture is only as trustworthy as the device that reports
  it; only `source_network` and `external` checks are judged without it.
- T37 and T38: someone who can drop traffic between a device and its
  controller can force the connection through a gateway. That changes the
  carrier, not the protection. A `source_network` check then fails.
- T28 and T26 rest on OIDC and WebAuthn verification written for ZenTrust
  rather than a widely used library (ADR 0005); it is tested against
  fixtures and a browser's virtual authenticator, but needs an external
  review before production.
- On appliances without a TPM the controller's keys are files with mode 0600
  readable only by the zentrust user.
