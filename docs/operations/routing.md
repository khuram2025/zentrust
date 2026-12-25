# Multi-interface routing on an encrypted controller pair

The optional IPv4 router runs only on the active appliance. A single-interface standalone controller and a conventional two-interface HA pair do not need this module. This profile adds exactly two transit interfaces and a dedicated management interface to the pair. It does not make the host a general-purpose LAN gateway.

## Roles

| Interface | Assignment | Traffic |
| --- | --- | --- |
| Service | Existing externally fenced service address | Controller, devices and the single host default route |
| ztha | Unique per node | Restricted PostgreSQL replication and HA maintenance |
| ztmgmt | Unique per node | Administrator SSH and active HTTPS, limited to approved source addresses |
| ztwest | Shared address on its own isolated segment | First transit peer |
| zteast | Shared address on a second isolated segment | Second transit peer |

Pin interface names by permanent MAC in Netplan. Use independent virtual switches for the transit ports. Keep the transit ports unnumbered and down in the host namespace. Disable DHCP, IPv6 router advertisements and automatic link-local addressing on those interfaces. Drop host traffic from both transit ports in the host firewall. Keep host IPv4 forwarding disabled. Keep administrative addresses and routes out of the transit configuration. Validate connectivity to a recovery console before changing management.

## Prepare a pair

1. Verify the encrypted off-host backup, database replay, witness authority, controller versions and power fencing. Work on the inactive VM first. Add hardware only with that VM powered off. Retain each node's original configuration separately.
2. Install the distribution BIRD 2 package and iputils-arping on both nodes. Mask the default bird.service before installation. Only the isolated instance should run. Check that no other router depends on the distribution service.
3. Install the managed controller package and create /etc/zentrust/routing.json as a root-owned mode 0600 file. Use different hardware addresses on each node and the same logical port settings. Use the format below after replacing all example values. Check for overlap with remote, overlay and management networks as well as local routes.
4. Validate each configuration with the command below. Enable the units on both nodes. Start routing on the existing active node only. The HA grant, database role, service address, MAC bindings and duplicate address checks all have to pass.
5. Confirm the approved routes and traffic from independent endpoints. Repeat after a supervised fenced transfer. Check the former primary has no transit namespace and that database replay is current before returning it to service.

```json
{
  "ports": {
    "ztwest": {
      "mac": "02:00:00:00:00:01",
      "address": "10.1.1.1/30",
      "peer": "10.1.1.2",
      "mode": "ospf",
      "learn": ["10.1.2.0/24"],
      "static": ["10.1.3.0/24"]
    },
    "zteast": {
      "mac": "02:00:00:00:00:02",
      "address": "10.2.1.1/30",
      "peer": "10.2.1.2",
      "mode": "bgp",
      "local_as": 64513,
      "remote_as": 64514,
      "learn": ["10.2.2.0/24"],
      "static": []
    }
  },
  "icmp": true,
  "tcp": [8443],
  "udp": [3478]
}
```

```sh
sudo python3 -IB /usr/share/zentrust/appliance/managed/routing.py check
sudo systemctl enable zt-routing.service zt-routing-refresh.timer
# Active primary only
sudo systemctl start zt-routing
sudo birdc -s /run/zt-routing/control/bird.ctl show protocols
sudo birdc -s /run/zt-routing/control/bird.ctl show ospf neighbors
sudo ip -n zt-routing route
sudo ip netns exec zt-routing nft list table inet zt_transit
sudo zt health
```

## Traffic and failure behavior

- Each /30 connects one peer. Supported modes are static, OSPFv2 point-to-point in area 0 and directly connected eBGP with distinct private ASNs. OSPF uses a one-second hello and four-second dead interval. BGP uses a three-second keepalive and nine-second hold time. Use compatible settings on the peer.
- Static prefixes use that port's peer as the next hop. Dynamic import is an exact prefix allowlist. Only approved opposite-side prefixes are exported. Static-only mode has an empty learn list and no AS fields. No default, public or overlapping prefixes are allowed. Set at most 16 static and 16 learned prefixes per side.
- The isolated forwarding policy permits configured services symmetrically between approved endpoints. Other new transit flows are dropped. It is separate from mesh access rules. It does not implement user-aware or application-aware inspection.
- During a switch the original router stops. After fencing, the new primary claims the service and transit addresses, sends gratuitous ARP and forms new routing adjacencies. No connection state is synchronized. Keep static return routes on both ends if they must remain independent of dynamic convergence.
- Use Appliance → Interfaces & routing for read-only monitoring. The console shows the last health sample. Verify the live role with the witness during transitions. Review the service journal if either peer stays down. A missing link alone must never elect a primary.
- To roll back this optional feature, stop and disable the two routing units on both nodes, move the routing configuration into a protected offline backup, and verify both transit ports are down. Preserve the existing service and HA links. Keep the approval and fencing process in [the pair guide](encrypted-pair.md).

Use isolated, trusted peer networks for this initial profile. Peer authentication, IPv6, multipath, connection-state replication and independent physical failure domains require additional design and validation. Do not connect this lab profile to production routing peers.
