# ADR 0010: Network lock

Date: 15 December 2026. Status: accepted.

## Context

The controller decides who is in the network. If it is compromised, it can
enrol a device of the attacker's and give it access (threat T23). Signed
maps do not help: the controller holds the map key. Tailscale answers this
with Tailnet Lock: keys held by administrators must sign every node.

## Decision

1. **Lock keys** are Ed25519 keys held by administrators (`zt-lock keygen`),
   on their own machines, never on the appliance. Up to 16.
2. **Lock state** is a version and the set of trusted keys. Each new state
   is signed by a key of the previous one; the genesis by one of its own.
   The controller stores the chain (`lock_updates`) and sends it in every
   map; it checks updates before storing them but cannot make them.
3. **Devices verify** the chain themselves and keep the newest state they
   accept in `lock.json`. They take the genesis on first use, then only
   updates signed by keys they already trust, never an older version, and
   never a replacement genesis. Lifting the lock is a signed update with no
   keys.
4. **Device signatures** cover a device's WireGuard and discovery keys.
   With the lock on, devices drop any peer without a valid signature from a
   trusted key, whatever the map says.
5. **Workflow**: the console shows the state and unsigned devices and
   offers the lock file; `zt-lock sign --all-unsigned` signs from it,
   printing each device for the administrator to check; the result is
   pasted back. New devices stay unreachable until signed.

## Consequences

- A compromised controller cannot add a device to a locked network, roll
  the lock back or swap its keys. It can still withhold maps or remove
  devices (denial of service), and it still decides policy between signed
  devices.
- Trust on first use: a device enrolled while the controller is already
  compromised could take a forged genesis. Enrol before compromise, or
  compare `zt-node status` (lock keys) with the administrators' keys.
- Losing every lock key means devices cannot be signed again; keep one key
  offline for recovery (`zt-lock init --trust <recovery key>`).
- Signing every device is a manual step; large fleets will want an API
  client or a signing service on an administrator's hardware key.
