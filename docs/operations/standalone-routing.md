# Standalone appliance routing in 0.0.44-1

An owner can inspect interfaces and the installed IPv4 routes under **System → Appliance** and **Routing**. The management interface remains in the system routing table. The gateway uses separate Ethernet ports and an isolated routing table. The appliance does not need a second NIC for normal mesh operation. This feature concerns access from network members to a private LAN through a dedicated port. HA transit configuration remains under **Appliance**.

## Choose the route scope

- **Routing → Routes** is the default. Routes created here for all networks are available to all current and future networks. Existing routes without an explicit network keep their original behavior.
- **Network** limits a new route to approved members of the selected network. A network's own **Routing** tab lists its routes with the ones it inherits, and adds new ones to that network. Changing an inherited route there changes it for every network. A device with memberships in multiple networks can receive the routes of each approved membership.
- Neither scope grants access by itself. Route approval, the access policy, device health and isolation still apply. The policy compiler checks membership before issuing grants to the client and the gateway, including when a service rule covers a larger or smaller subnet.
- The gateway has one forwarding table. Destination prefixes cannot overlap across scopes. To change scope, select **Edit**, review grants and withdraw any approval before saving. The installed IPv4 table is a read-only view of the appliance.

## Test a route without forwarding traffic

Choose **Add route**, confirm the scope and interface, then enter a private IPv4 subnet or a single host such as `172.20.9.2/32`. Use **Save as draft** to test without a router. The appliance stores up to eight drafts. Reload to check the saved value, choose **Edit draft** and **Save draft**, or choose **Delete draft** and confirm. Drafts never change the forwarding table, restart the gateway or advertise routes to clients.

To publish a remote host, choose **Via router** and enter the address of a router on the interface LAN that reaches the destination. For a local subnet use **Directly connected** or **Publish subnet** in the appliance IPv4 table. Review the proposed correction when the input has an extra dot or contains host bits. System routes and the primary management link remain protected.

## Publish a destination

1. Connect an additional Ethernet NIC to its virtual switch. Check the port group and link state. Compare the MAC address under **System → Appliance** with the hypervisor inventory. The appliance periodically detects new links. A hypervisor that cannot hot-add a NIC may require a shutdown.
2. An enabled, connected spare NIC with a private DHCP lease can be selected directly in **Add route**. Confirm the move only if its current system routes can be replaced. Otherwise choose **Edit** on a free interface and enable it. Choose **DHCP** for a private lease or **Static IP** for an unused address and prefix, for example `172.20.8.1/24`. Save and check the address. The isolated DHCP client ignores gateway and DNS options. Confirm that giving up any automatic address on that interface is safe. The gateway isolates that port from the management namespace.
3. Select **Routing → Add route**. Choose the dedicated port and enter a private destination. For `172.20.8.0/24`, leave Next hop blank. For a separate subnet such as `172.20.9.0/24`, supply the router on the first subnet, for example `172.20.8.254`. Hosts on the LAN see the gateway port address as the source.
4. Review existing policies before **Approve route**. Existing broad grants can be effective immediately. An approval makes the destination eligible for policy. Choose **Create access rule**. Check the source and destination, especially when opening the editor from the global view. Select only the required protocols and ports. Preview the impact, save and complete any second approval.
5. Verify a client route and reach a host behind the gateway using the allowed service. To test ping, allow ICMP and verify that the destination responds to echo requests. The gateway itself does not provide an echo test endpoint. Check that an unrelated network has no access. A controller dashboard alone cannot verify a destination.

## Fail over when a gateway loses its network

A gateway that stays connected but loses the network behind it, for example through an unplugged port, keeps its routes unless it is told what to check.

1. Offer and approve the same destination on a second gateway. Set **Priority** on each to choose which one carries it.
2. Choose **Check a target** in the menu of the route and enter an address that is always on behind it, such as the router or a server. Use a TCP port if the target does not answer to ping. Do not use the gateway's own address.
3. The gateway checks the target every 10 seconds. After three failures in a row the other gateway takes over, in about half a minute. After three answers the route returns.

The state of the route names the target and whether it answers. **The gateway does not check** means that its client is too old. A gateway that is the only one left keeps the route even while its target is silent. The appliance accepts only replies to its own checks on its gateway ports.

## Review route changes with two people

Enable **System → Advanced → Two-person approval** with at least two enabled owners or policy admins. Review requests in **Policy → Pending changes** using a different signed-in account. API tokens can request device route changes. Approval requires an interactive session. A request expires after seven days. If the gateway, tags, advertised routes, active approvals or saved settings changed, refresh and resubmit. Review both the recorded state and the proposed values.

| Change | Required reviewers when enabled | Emergency action |
| --- | --- | --- |
| Approve an offer, add a device route or exit, or replace grants with a mix of additions and removals | Two owners or network admins, in any combination | Submit only removals for immediate withdrawal. Declining an offer also takes effect immediately. |
| Change device scope, priority or health target | Two owners or network admins | Withdraw the route first when access must stop immediately. |
| Trust a tag for a destination | Two owners or network admins | Remove trust immediately to prevent new automatic grants. Revoke existing approvals separately. |
| Publish appliance routes or change gateway ports | Two interactive owners | Remove routes with the ports unchanged. Saving drafts alone also remains immediate. Verify the maintenance result after approval. |

A **202** response with a **pending** ID means that the change awaits review. It grants no additional access. Rejection or cancellation leaves routing unchanged. To restore a withdrawn grant, submit a new request. Audit records identify the requester and reviewer. Disabling two-person approval also requires a second reviewer.

With this protection enabled only gateways reviewed together with a trust rule can gain automatic approvals under it. Gateways added to the tag later and rules created without review are ineligible. Remove and resubmit the trust rule to review a new set. Existing route approvals remain until withdrawn. With protection disabled, the original behavior applies to every approved device with the tag.

## Approve the routes of trusted gateways automatically

Under **Routing → Automatic approval** an administrator who may approve routes can trust a tag for a prefix. An approved device with that tag then offers any subnet inside the prefix without waiting. Trust `0.0.0.0/0` to approve exit nodes; no other prefix does. Declining a route or withdrawing its approval holds for these devices too. Firewall rules still decide who may use a route.

## Changes and recovery

- Filter by enabled state or search by name, address or MAC. Switching off a gateway port pauses its routes and retains their settings. Enabling it resumes forwarding once the port has a compatible address and the gateway is connected. Existing grants may take effect immediately.
- The primary management port stays enabled. To switch to DHCP, reserve its current registered IP first. To configure static addressing, keep the registered IP and enter the prefix, gateway and DNS server. Select **Test settings**, check management connectivity, then **Keep settings** within 90 seconds or **Revert now**. Unconfirmed changes expire automatically. Keep the VM console available during this test.
- A missing management address pauses port changes. HA, system and externally configured ports are protected.

- **Networks → Routing → Appliance routing table** opens the table with the network selected. **Access rules** manages the individual grants. Remove a grant to detach a network, taking overlapping grants into account.
- Use **Edit** or **Delete** on a saved client route. Withdraw an active approval in the editor, then save changes or confirm deletion. Access policies remain saved. Review them before republishing. Inherited rows link to the appliance scope. Release unused ports under Interfaces. Changing ports or routes restarts the isolated gateway. Allow the encrypted sessions to reconnect.
- Record the port MAC, address, prefix and next hops outside the VM. Hardware bindings and the gateway's local identity are not part of the controller database backup. If restoring on different hardware, reconcile the old gateway device and approvals before enabling new routes.
- The system table is read-only. Default routes, internet exits, IPv6 forwarding and HA transit configuration are outside the standalone editor. It supports up to eight dedicated interfaces and 24 explicit routes. Avoid overlaps with local networks, management, overlay and device address pools.
