# ADR 0006: Where time-based access and posture are enforced

Date: 15 December 2026. Status: accepted.

## Context

Phase 2 adds rules that hold only at certain times (start and end, weekly
hours, just-in-time approvals) and rules that depend on device health. The
question is where each condition is evaluated, given that devices must keep
working, and fail safe, while the controller is unreachable.

## Decision

1. **Time is evaluated on the controller, and its result travels with the
   grant.** The controller evaluates schedules in the rule's IANA time zone
   (with `jiff`, which follows the tz database for daylight saving), compiles
   only rules that are open now, and stamps each grant with `until`, the
   moment it closes. The node drops a grant at `until` by itself and closes
   its flows. A cut-off device therefore never keeps access past its window,
   while it never needs a time zone database or the rule itself. Opening a
   window needs the controller (a cut-off device cannot gain access), which
   is the safe direction.
2. The controller sleeps until the next opening or closing of any window or
   grant (at most a minute) and recompiles then, so a window opens within a
   second of its time.
3. **Posture is reported by the device and judged by the controller.** The
   map lists the checks; the node runs them and reports results; the
   controller decides which checks pass (stale results fail), applies
   `require_posture` to rule sources and quarantines devices that fail
   required checks. Judging on the controller keeps one place of truth for
   the console and the audit trail, and lets administrators change checks
   without new client releases for each threshold.
4. **Quarantine is a policy state, not a separate mechanism.** A quarantined
   device takes part only in rules marked `remediation`; the same compiler
   and the same stateful filters enforce it.
5. **Recent MFA is a time limit per user.** A rule may set
   `mfa_max_age_minutes`. The controller records when each user last
   completed MFA (console sign-in with TOTP or a user-verified passkey, SSO
   whose MFA is trusted, a fresh TOTP code under *Request access*, or
   enrolment with password and TOTP) and compiles such a rule into one
   grant per user whose MFA is recent enough, limited to that user's
   devices and ending when the MFA grows too old. That end travels to the
   device as `until`, exactly like a schedule window, so an offline device
   closes on time too. Devices without a user (tagged servers) never match.
   Old clients need nothing new. Re-prompting on the device itself after
   sleep or unlock needs a client UI and is left to the clients.

## Consequences

- Clock skew on the device shifts when a grant ends by the size of the skew;
  devices are expected to use NTP. Grants are also bounded by the map's
  lifetime.
- Client posture cannot resist a user with root and a modified client
  (threat model T27). Two kinds are therefore judged by the controller and
  never sent to devices: `source_network` (the source address of the
  device's control connection as the controller's socket sees it; behind a
  proxy that is the proxy) and `external` (attributes an EDR or MDM server
  reports at `POST /api/device-signals`, optionally no older than a set
  age). Signed evidence (TPM quotes) can follow as further kinds.
- A required check that a platform cannot run (for example disk encryption
  on an unknown Linux layout) fails; administrators limit such checks to
  platforms where they work.

## Control source and tunnels

In Devices, open a device and choose Network access. **Controller
connection** shows how it reaches the controller and, for a direct one,
the address it connects from. The same observation appears in `GET /api/devices` under `control_source`. A `socket` value means
the controller observed that IP on an authenticated control connection.
The address can be a shared NAT or a remote proxy. Only allow such an
address when every client behind it may satisfy the network check.
The control path and the device's mesh traffic can take different routes.

The cloud connector passes TLS through a local socket. The controller
cannot distinguish the connector from a local client. Both show as
`local_proxy` with an unknown origin. Recovering an original address
would require authenticated evidence tied to that specific connection.
Forwarded headers, advertised peer addresses and database history are
never used. A disconnect removes the observation. A new session replaces
the previous one. A session silent for 90 seconds is closed and the device
counts as offline (from 0.0.65; before, it only became `stale`).

From 0.0.65 a Windows device prefers a direct connection and falls back to
a gateway, so the same device can pass `source_network` at one moment and
fail it at another. See [direct access](../operations/direct-access.md).

Only a current `socket` value can pass `source_network`, even for a
catch-all network. Test in reporting mode before requiring this check.
For tunnel-only deployments use an independently verified external
signal for posture. An offline device can retain a previously issued map
until its existing expiration.
