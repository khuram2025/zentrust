# The Linux client

`zentrust-node` installs `/usr/bin/zt-node`, the `zentrust-node` service
and its helpers. State lives in `/var/lib/zentrust-node` (root only);
extra options for the service go in `ZT_NODE_ARGS` in
`/etc/zentrust/node.env`.

Two packages carry the same client:

- **Debian and Ubuntu:** `zentrust-node_<version>_amd64.deb`
  (`sudo apt install ./zentrust-node_*.deb`), built by
  `packaging/deb/build.sh`, with an AppArmor profile.
- **RHEL 9 and newer, AlmaLinux, Rocky, Fedora:**
  `zentrust-node-<version>-1.x86_64.rpm` (`sudo dnf install ./zentrust-node-*.rpm`),
  built on AlmaLinux 9 by `packaging/rpm/ci.sh` (CI job `rpm`, artifact
  `rpm-packages`). It runs under the distribution's default SELinux policy
  for system services; there is no AppArmor there.

The RPM build reports the platform `linux-x86_64-rpm` (see
`zt-node version`), so the appliance offers it only releases signed for
that platform. To publish an RPM update, sign it with
`zt-release sign --product zt-node --platform linux-x86_64-rpm --version <version> ...`
and add it beside the Debian release; RPM clients install it with `dnf`.

1. Enrol: `sudo zt-node enrol --controller https://zentrust.example.com:8443 --pin sha256/...`
   (add `--tpm device:/dev/tpmrm0` to seal the keys to the TPM).
2. Start: `sudo systemctl enable --now zentrust-node`.
3. `zt-node status` shows the node's state to root and to members of the
   `zentrust-users` group.

## Looking at the client

- `zt-node status` prints the running client's status as JSON, the stable
  format for scripts; `zt-node status --text` prints it for people.
- `zt-node peers` lists the peers this device may reach: address, path
  (`direct <address>` or `relay`), last handshake, traffic and whether the
  tunnel has a post-quantum key.
- `zt-node netcheck` explains how the device connects, without changing
  anything: whether the controller resolves and answers TLS with the
  pinned key (so the relay over TLS can work), whether UDP reaches the
  edge and which public address and port the NAT gives (a NAT that keeps
  the local port usually allows direct paths), and whether the router
  offers NAT-PMP, PCP or UPnP port mapping. It exits with 1 if a check
  fails. Run it with sudo, since the state directory is root only; it
  uses a throwaway TLS key, never the device's own.
- `zt-node version` prints the version and the platform the client takes
  updates for.

The client notices a new local address (a new DHCP lease or network)
within about 3 seconds, republishes its addresses and checks its public
address again.

## Networks behind gateways

The client adds a route with metric 5 for each network it reaches through a
gateway. A machine that is on such a network itself keeps using its own port:
the kernel's own route has metric 0. The mesh takes over only while that port
is down. A gateway gets no mesh route for a network it offers itself.

Up to 0.0.55 the mesh route had no metric and took the place of the
machine's own route to the same network, which stayed missing after the mesh
route was gone. After updating such a machine, check `ip route show dev
<port>`; if its own network is missing, reapply the network settings (for
example `netplan apply`) or restart it.

## LAN lockdown and kill switch

Two optional protections, both off by default. Add them to `ZT_NODE_ARGS`
and restart the service.

### `--lan-lockdown`

While the client runs, the device neither reaches nor answers its local
network outside the mesh: traffic to and from private (RFC 1918), shared
(100.64.0.0/10), link-local and multicast addresses is refused unless it
goes through the tunnel. Public addresses are not affected. What keeps
working:

- the mesh itself: the client's own connections to the controller, the
  relay and peers (including peers on the same LAN), and router port
  mapping, which all carry the client's firewall mark `0x5a54`;
- DHCP, IPv6 neighbour discovery and router advertisements;
- DNS (port 53) to a resolver on the local network, so names still
  resolve;
- networks that a gateway publishes through the mesh.

Connections to the local network that were open before the lockdown are
cut too, so do not turn it on over an SSH session from the same LAN.
The rules are one nftables table, `inet zentrust_lockdown`. A clean stop
removes it; if the client dies, the table stays until the client starts
again, so a crash fails closed.

### `--kill-switch`

Traffic for the mesh never leaves outside the tunnel, even while the
client is stopped, has crashed or the machine is still booting. Without
it, when the client stops and its routes go, a connection to a mesh
address or to a network behind a gateway follows the default route to the
local router instead.

Each mesh network (the overlay, the mesh resolver and every network routed
through a gateway) gets an `unreachable` route with metric 1000000. While
the tunnel is up its own routes win; without it the fallback answers "no
route to host". A route more specific than a mesh network still wins, so a
laptop in the office keeps reaching the office LAN directly even if a
gateway also publishes it.

With `--exit-node` as well, the exit routing rules stay in place and the
exit table keeps an unreachable default, so internet traffic stops rather
than leaving through the local router. The client's own marked traffic
(controller, relay, peers) and the local LAN are not affected. With an exit
and a kill switch the client must be able to reach a resolver on the
local network (or use the controller's IP address) to find the controller
while the tunnel is down.

The kill switch is saved in `/var/lib/zentrust-node/kill-switch.json`;
`zentrust-killswitch.service` restores it at boot before the network
starts. It stays after a clean stop as well. To turn it off:

    sudo zt-node lockdown off      # removes the kill switch and the LAN lockdown
    zt-node lockdown status        # shows what is in place

Starting the client without `--kill-switch` also removes it, and so does
removing the package.

### Required by the appliance

An administrator can require either protection for chosen devices
(settings `lockdown_lan` and `lockdown_kill_switch`, with the same
selectors as rules). The device's map then carries the requirement and
the client applies the stricter of the map and its own flags: the
appliance can turn a protection on, never off. When the requirement is
lifted, the client goes back to its own flags within seconds of the new
map. `zt-node status --text` shows what is in force under `lockdown`.
A kill switch the appliance required stays in place across restarts until
a map says it is no longer required, so a restart opens no gap.

On Linux both protections need `nft` and `ip`; if either cannot be
installed the client refuses to start rather than run without it.
Windows clients apply them, and an appliance requirement, through the
filtering platform instead (see
[windows-and-macos-clients.md](windows-and-macos-clients.md)).
