# How devices connect, and why one is on the relay

**Monitor, Connections** lists every pair of devices that rules let talk. A pair is direct, relayed, offline, or without a report when neither client sends one. **Map** draws the same pairs: a solid line is direct, a dashed line is relayed, a dotted line is offline. The map holds up to 40 devices, so choose a network or a device in a larger installation.

## Why a pair is relayed

Open a pair. The panel names the reason at each end and what to change there.

| Reason | What to change |
| --- | --- |
| Network allows the relay only | The path policy under the network's settings |
| Set to relay only on the device | The client's own relay only option |
| UDP blocked | Allow outgoing UDP on that device's network |
| Peer did not answer | Allow incoming UDP 41641 at one end, or turn on UPnP or NAT-PMP in its router |
| Strict NAT | Turn on UPnP or NAT-PMP, or forward UDP 41641 to the device. With strict NAT on both sides, one side is enough |
| Direct path lost | Look for an unstable link, or a firewall that closes idle UDP connections |

Relayed traffic is encrypted between the two devices in the same way as direct traffic.

## Test a connection

**Test now** in the panel asks both devices to reach each other for five seconds, on every address they know and through the relay. The result shows what was answered at each end. A test changes no rule and no path, and is written to the activity log. It needs the devices permission. Addresses are not reported, only whether they are local or public.

A client older than 0.0.55 takes no part and does not answer probes through the relay. Its end shows as too old.

## Round trip and history

The round trip of a direct pair is measured between the two devices. Through the relay it is the sum of what both measure to the relay, so it is an estimate. It is missing while a device reaches the relay over TLS.

Every five minutes the controller records how each connected pair runs. **History** shows, per hour for up to two weeks, the share that ran direct and the average round trip, for all pairs or in the panel for one. A gap means that no pair was connected or the controller was down. With more than 10,000 connected pairs only the totals are kept.
