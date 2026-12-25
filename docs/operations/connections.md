# How devices connect, and why one is on the relay

This page is about paths between devices. For the connection between a device and its controller, see [How devices reach the controller](direct-access.md).

**Monitor, Connections** lists every pair of devices that rules let talk. A pair is direct, relayed, offline, or without a report when neither client sends one. **Map** draws the same pairs: a solid line is direct, a dashed line is relayed, a dotted line is offline. The map holds up to 40 devices, so choose a network or a device in a larger installation.

## Why a pair is relayed

Open a pair. The panel names the reason at each end and what to change there.

| Reason | What to change |
| --- | --- |
| Network allows the relay only | The path policy under the network's settings |
| Set to relay only on the device | The client's own relay only option |
| UDP blocked | Allow outgoing UDP on that device's network |
| Peer did not answer | Check the firewall at each end for the configured UDP port. Windows Connect uses 41746. |
| Strict NAT | Check NAT rules for the configured UDP port at one end. Windows Connect uses 41746 with automatic mappings disabled. |
| Direct path lost | Look for an unstable link, or a firewall that closes idle UDP connections |

Relayed traffic is encrypted between the two devices in the same way as direct traffic.

## Test a connection

**Test now** in the panel asks both devices to reach each other for five seconds, on every address they know and through the relay. The result shows what was answered at each end. A test changes no rule and no path, and is written to the activity log. It needs the devices permission. Addresses are not reported, only whether they are local or public.

Upgrade both clients to 0.0.59 or later for connection tests and relay measurements. An older client without test support shows as too old.

## Round trip and history

The round trip of a direct pair is measured between the two devices. Through the relay it is the sum of what both measure to the relay, so it is an estimate. It is missing while a device reaches the relay over TLS.

Every five minutes the controller records how each connected pair runs. **History** shows, per hour for up to two weeks, the share that ran direct and the average round trip, for all pairs or in the panel for one. A gap means that no pair was connected or the controller was down. With more than 10,000 connected pairs only the totals are kept.
