# How devices reach the controller

A device keeps a control connection to its controller. It carries signed maps, health reports and changes, never the traffic between devices. **Devices reach each other on their own paths**, described in [How devices connect](connections.md). Either can be direct while the other is not.

One exception shares the controller's address: on a network that blocks UDP, devices relay their encrypted traffic over a second connection to the same device API. It takes the same way as the control connection, also through a public address that you approve here, and is interrupted for a moment when that way changes.

From 0.0.65 Windows Connect tries, in this order:

1. The controller's own private address, on the same network or routed to it.
2. A public address that an owner approved, or that the router forwards on request.
3. The regional gateway that answers best, then the other gateways.

A device without a usable direct address works through a gateway as before. Older clients keep using gateways, and a 0.0.65 client works with an older controller.

## What makes a direct connection safe

- The addresses described here come only from the network map, which the controller signs. Nothing is learned from the local network, from a gateway or by scanning. They stop counting when the map expires.
- The administrator of the cloud gateway can enter one more public address for a controller there. The bridge in Windows Connect learns it from the authenticated directory reply and may use it instead of a gateway. The settings below do not control it. The controller key is checked there as everywhere.
- Private entries must be private addresses and public entries public ones. Loopback, link-local, shared (100.64.0.0/10) and multicast addresses are refused, and so is an address inside one of the device's own ZenTrust networks.
- The device checks the controller key it was enrolled with before it shows its own certificate. Something else at the address is not used, and is not asked again for at least five minutes, unless the device's network changes or Windows Connect restarts.
- Direct or not, approval, health checks, quarantine, revocation and expiry are the same.

## Settings

**System → Cloud and license → Direct access** shows how many devices are connected directly and through gateways, and the addresses they are told. Everyone with a console role can read it. Only owners can change it, and each change is in **Activity**.

| Setting | Default | Meaning |
| --- | --- | --- |
| Private network | On | Tell devices the appliance's own private address. The extra addresses below do not depend on it |
| Extra private addresses | None | For example an address in a routed site. Up to two |
| Approved public addresses | None | An address and port that you forward to the device API. Up to two |
| Ask the router for a port | Off | The controller asks its router for a public TCP port with PCP, NAT-PMP or UPnP |

At most four addresses are told to devices, in this order: the appliance's own, extra private ones, approved public ones, the router's. The page names those that no longer fit. A saved address reaches all connected devices within moments. They move to it once one check has succeeded, if it never failed before.

The device API listens on TCP 8443. The console on 9443 is separate and is never offered. Forwarding a port makes the device API reachable from the internet. It still answers only the pinned protocol, and accepts only enrolled devices and enrolment requests. Approve a public address only if you want that, and limit the sources in the firewall if you can.

The page says why no address is told: direct access is off, the appliance has no private address, its registration is not active, or its license ended.

### When the router does not help

- **Another router or the provider translates again.** The router's own address is then not public. The console says so, and no public address is told. Devices use a gateway.
- **The router refuses or does not offer it.** Forward the port by hand and approve the address, or use a gateway.
- **UPnP** is accepted only from the default gateway. Its answers can still be dropped by the appliance firewall. PCP and NAT-PMP are not affected.
- **The controller was stopped while the port was open.** The router keeps it for up to two hours. Some UPnP routers keep it until someone deletes it, so check the router's list.

TCP hole punching is not supported. With a translating router on both sides and no forwarded port, the control connection uses a gateway. Traffic between the devices can still be direct.

## Fallback and return

| Event | What the device does |
| --- | --- |
| Start | Tries direct addresses first. A gateway joins after 0.8 seconds, and the first verified answer wins |
| A direct connection goes silent | Gives it up after 13 seconds without an answer, at once if it is closed, and connects through a gateway without a pause |
| A gateway goes silent | Gives it up after 20 seconds without an answer |
| A direct path does not answer | Tries it again after 15 seconds, then less and less often, at least every 2 minutes |
| A direct path is back | Checks it every 10 seconds and moves after 3 good checks in a row. The controller has to accept the new connection before the old one is left. After a long failure the return can take two and a half minutes |
| A direct path breaks again within 2 minutes | Waits 30 seconds, then twice as long each time, up to 15 minutes |
| The network changes | Forgets earlier failures and tries again |

A request that was interrupted is not sent again on the other path by the connection itself. After each new connection the device receives the current map.

## Without the internet

Devices on the controller's network stay connected to it and keep receiving changes. This does not extend anything: signed maps, time-limited rules, enrollments and the appliance license expire at their usual times. When a map expires the device drops its peers.

- **A device that was off for longer than the map lifetime** (12 hours by default) no longer knows a direct address. It has to reach the controller through a gateway once, so it needs the internet, even beside the controller.
- **When the license or the registration ends,** the controller stops telling direct addresses and connected devices lose their direct connection. The gateways do not carry them either. Access then ends with the last signed map. Renew before the end date.
- **While cloud access is paused** the controller keeps telling its last known address. If the appliance gets another address meanwhile, devices cannot learn it. Reserve the address, or resume cloud access.

A device that cannot reach the controller keeps its last signed policy until it expires. Windows Connect then shows **Working offline** with that time, and **Policy expired** afterwards.

## What you see

- **Windows Connect** has a **Controller** row (path, gateway, latency, last answer, why it is not direct, and progress of a return) and a **Devices** row for paths to other devices.
- `zt-node status` prints the same in a `controller` line. `zt-node netcheck` tries each direct address and checks the controller key there.
- **Devices** has an optional **Controller connection** column, and the device page shows both what the controller sees and what the device reports.
- **Cloud and license** counts each connected device once. **Warm tunnels** are connections that the appliance keeps ready at each gateway for devices that need them. They are not devices, and many warm tunnels with no devices on a gateway is normal. A device that has just moved can be on two gateways for a moment, so the numbers per gateway do not add up to the number of devices.

## Network checks

The posture check **Connects from a network** judges the address that the controller's own socket sees. Only a direct connection has one. A device that falls back to a gateway fails such a check, and passes again after it returns. That was already so for devices that connect directly, but automatic changes of path make it happen more often. Do not use this check for access that must survive a fallback.

## Turn it off

Switch off **Private network**, remove all extra private and approved public addresses, and switch off the router port. The card then says **Off**. Connected devices move to a gateway within seconds of receiving the new map. The router is asked to close the port at once. No device needs a change.
