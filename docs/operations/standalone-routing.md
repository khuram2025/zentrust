# Standalone appliance routing in 0.0.42-1

An owner can inspect interfaces and the installed IPv4 routes under **Settings**. The management interface remains in the system routing table. The gateway uses separate Ethernet ports and an isolated routing table. The appliance does not need a second NIC for normal mesh operation. This feature concerns access from network members to a private LAN through a dedicated port. HA transit configuration remains under **Appliance**.

## Publish a destination

1. Connect an additional Ethernet NIC to its virtual switch. Check the port group and link state. Compare the MAC address under **Settings → Interfaces** with the hypervisor inventory. The appliance periodically detects new links. A hypervisor that cannot hot-add a NIC may require a shutdown.
2. Choose **Edit** on a free interface and enable it. Choose **DHCP** for a private lease or **Static IP** for an unused address and prefix, for example `172.20.8.1/24`. Save and check the address. The isolated DHCP client ignores gateway and DNS options. Confirm that giving up any automatic address on that interface is safe. The gateway isolates that port from the management namespace.
3. Select **Settings → Routing table → Add route**. Choose the dedicated port and enter a private destination. For `172.20.8.0/24`, leave Next hop blank. For a separate subnet such as `172.20.9.0/24`, supply the router on the first subnet, for example `172.20.8.254`. Hosts on the LAN see the gateway port address as the source.
4. Review existing policies before **Approve route**. Existing broad grants can be effective immediately. An approval makes the destination eligible for policy. Choose **Client network → Attach to** to open the policy editor with that source and destination. Select only the required protocols and ports. Preview the impact, save and complete any second approval.
5. Verify a client route and reach a host behind the gateway using the allowed service. To test ping, allow ICMP and verify that the destination responds to echo requests. The gateway itself does not provide an echo test endpoint. Check that an unrelated network has no access. A controller dashboard alone cannot verify a destination.

## Changes and recovery

- Filter by enabled state or search by name, address or MAC. Switching off a gateway port pauses its routes and retains their settings. Enabling it resumes forwarding once the port has a compatible address and the gateway is connected. Existing grants may take effect immediately.
- The primary management port stays enabled. To switch to DHCP, reserve its current registered IP first. To configure static addressing, keep the registered IP and enter the prefix, gateway and DNS server. Select **Test settings**, check management connectivity, then **Keep settings** within 90 seconds or **Revert now**. Unconfirmed changes expire automatically. Keep the VM console available during this test.
- A missing management address pauses port changes. HA, system and externally configured ports are protected.

- **Networks → Routing → Appliance routing table** opens the table with the network selected. **Access rules** manages the individual grants. Remove a grant to detach a network, taking overlapping grants into account.
- Withdraw approval before retiring an advertised route. Delete the relevant exact policies, remove the route, then release an unused port. Changing ports or routes restarts the isolated gateway. Allow the encrypted sessions to reconnect.
- Record the port MAC, address, prefix and next hops outside the VM. Hardware bindings and the gateway's local identity are not part of the controller database backup. If restoring on different hardware, reconcile the old gateway device and approvals before enabling new routes.
- The system table is read-only. Default routes, internet exits, IPv6 forwarding and HA transit configuration are outside the standalone editor. It supports up to eight dedicated interfaces and 24 explicit routes. Avoid overlaps with local networks, management, overlay and device address pools.
