# Network enrollment and routing

## Configure a trusted agent

A network ID is a public identifier. It cannot authenticate a controller, enroll an approved device, or override a rule.

For an organization build, set the build environment variable `ZT_NETWORK_DIRECTORY` to a JSON array of pairs. Each pair contains an HTTPS **device API** origin and its verified public TLS key pin. Obtain the public pin at a trusted console and verify the controller identity through the organization's normal channel. Keep environment-specific information outside the repository. Rebuild the agent after changing this directory. An ordinary build without it supports explicit enrollment and subsequent membership requests.

The agent queries up to sixteen configured locations over pinned TLS. A controller only answers for networks that have enabled discovery. The client submits the invitation, if any, to the responding trusted controller. Each device identity belongs to one controller. Multiple network memberships on that controller use the same underlying identity. There is no global public registry. An internet deployment needs a reachable device endpoint and relay infrastructure, a verified pin, and signed client software. Keep the management API private. Once enrolled, a Windows device prefers a [direct path to its controller](direct-access.md) where there is one. A network ID alone is still enough to join.

## Join

1. In **Networks**, create a network and open its **Access** tab. Enable discovery when new devices should be allowed to request access. Save changes.
2. Give the user the Network ID, or issue a single-use invitation. Invitations expire after 15 minutes. The private link is for pasting into the agent. Avoid tickets, command lines and logs. Cancel unused links from the same tab.
3. Install the Windows MSI and launch ZenTrust. Paste the ID or invitation and select **Request access**. The CLI equivalent is `zt-node connect` with input on standard input and the same key provider used at installation.
4. Verify the requester and device identity in **Devices** before approving any new computer. A network ID can be copied and a host name can be spoofed. Review the pending membership in **Networks → Members**. Invitation redemption approves only that membership. Optional automatic membership is limited to previously approved devices belonging to active users.
5. Create an access rule and preview the effect. For dedicated addresses, use the same network selector at both ends of the rule. Specify the allowed protocols and any applicable posture checks. Verify the final grants in the firewall matrix.

## Addressing and routing

An empty pool preserves shared addressing. To assign per-network IPv4 addresses, open **IP management** and specify an aligned private /16 through /29. The network and broadcast addresses are excluded. Allocations persist until the member is removed or the pool changes. Older agents keep their original shared address. A Windows agent checks local IPv4 routes when creating an adapter and refuses a conflict. Verify an assigned address on the endpoint before relying on it. Changing a pool can interrupt traffic.

Independent virtual interfaces use the host routing table. Duplicate CIDRs and overlapping pools are rejected. No separate VRF is created. The original transport address still follows all applicable rules. Review broad and cross-network rules when establishing isolation.

On a standalone controller, new **Client routes** use **Routed** mode by default. For a route scoped to one network, the appliance forwards each authorized member's assigned network IP. It maps replies back to the authenticated tunnel IP. The network needs an IPv4 pool. A missing or ambiguous address blocks forwarding. An all-networks route uses the shared tunnel subnet and each client's tunnel IP.

Before approval, add a return route on the LAN router for the indicated client subnet via the gateway's LAN address. Allow the required traffic from that subnet in downstream firewall policies. Reserve the gateway address if it uses DHCP. Use **NAT** when a return route is unavailable. Downstream systems then see the gateway interface IP. Access rules still apply in both modes.

Existing published routes keep NAT on upgrade. To switch a route, prepare the return path, withdraw approval, edit **Source address**, save and approve again. This interrupts access briefly. Test a new session and check the source in the destination logs. To revert, repeat with NAT. Remove dependent appliance routes before changing a network pool or deleting the network.

On a Linux gateway, advertise an authorized prefix with `--advertise-route`. Approve it under the gateway's device settings. Choose **Routing** on the intended network and create an explicit rule to the subnet. Multiple gateways advertising the same prefix use the existing online-first election. Gateway approvals are controller-wide. The network source selector scopes access to the route. For an exit gateway, advertise and approve the default route and explicitly select the gateway with `--exit-node` on the client. Validate the return path and firewall on an isolated network first.

Configure additional relays using repeated `--edge-public` values on the controller and run each edge with the controller's **public** map verification key. Agents register and probe up to sixteen signed candidates and select a responding endpoint by round-trip time. A direct path is preferred. If UDP fails, the existing TLS fallback uses the controller. Independent fault tolerance requires separate hosts and networks.

Before advertising a relay, verify that every participating client and gateway can register with it. Check both the firewall and service-level address restrictions. On a multihomed host, verify that probe replies come from the advertised address and port. A client can select a responsive relay that cannot reach its peer. In that case, a healthy controller connection alone does not establish that the path works.

Test by withdrawing one relay at a time in a lab. Confirm that both peers select a reachable candidate, then send traffic in both directions and through each approved subnet. Record loss during the switch separately from delivery after convergence. Restore all relays and confirm that direct paths recover where available.

From 0.0.32, a node with multiple signed relay candidates probes them every two seconds. With UDP relay transport it sends a second copy of a sealed frame to at most one other recently responsive endpoint. This can double bandwidth for relayed traffic. Direct connections and TLS streams send a single copy. WireGuard rejects duplicate data before delivering it to the local interface. The selected relay shown in status is the preferred path. A fresh backup takes priority over any recovering one, and an endpoint silent for 30 seconds becomes ineligible for backup traffic. If every UDP path stops responding, the node requests the TLS relay after about six seconds with multiple candidates. Expect an interruption during a transport change.

### Verify an exit gateway on Windows

Use an approved Linux gateway and select it by name with `--exit-node` on the Windows client. Keep management reachable over a more specific LAN route. Confirm that `zt-node status` shows the intended exit and that `Get-NetRoute` lists both IPv4 half-defaults and, on a dual-stack machine, both IPv6 half-defaults on the tunnel. IPv6 traffic is dropped inside the tunnel until IPv6 forwarding is supported. The physical default routes remain in place.

Use isolated test destinations with a physical-interface firewall guard. Verify one allowed and one denied port, revoke the route approval and confirm that the exit destinations become unreachable while authorized peers stay reachable. Restore approval and repeat the tests. When the exit is deselected, check that all four temporary routes disappear before removing the test guard.

## Rollback

Remove test rules and routes, cancel unused invitations, and withdraw the pool before removing a network. Verify endpoint route removal and the audit chain. Take a verified backup before changing controller versions. Migration 0017 adds network settings, address assignments and hashed invitations. Use the matching database backup and installer set for a full rollback.
