# Managed appliance pilot

## Install and operate

Use a new Ubuntu 26.04 VM. Keep a separate recovery console. Verify the upstream disk checksum through a trusted channel. Use a dedicated build host with Rust, the controller build dependencies, dpkg-dev and a built console. Build the Debian packages with `ZT_DEB_REVISION=1lab1 bash packaging/deb/build.sh`. Keep the controller and console in the same release. Verify the package digest before provisioning.

For internal templates, run `sudo bash packaging/deb/appliance-images.sh cloud.vmdk CLOUD_SHA controller.deb DEB_SHA new-directory` with qemu-utils, xorriso and loop device support. It emits a setup data ISO, VMDK, VHDX and QCOW2 with matching logical contents across the disks. Use VMware OVF Tool on a clean EFI VM definition pointing to the unbooted VMDK to create an OVA. Attach a new NoCloud seed with a unique instance ID and your maintenance public key at deployment. The ISO contains setup files for an existing Ubuntu installation. It cannot boot alone. The pilot cloud images have no disk encryption. Use the reviewed encrypted installation path with a vTPM and offline recovery key for hardware validation. Never export a running or previously provisioned controller as a template.

On a fresh VM review the package reduction with `sudo bash appliance/managed/baseline.sh`. Only apply with `--apply` after inspecting the removal set. Verify the management CIDR includes your workstation. Run `sudo /opt/zentrust/provision` from a trusted template, or use the package and `sudo zt setup`. Record the initial certificate fingerprint over the pinned management channel. Enroll the first owner's authenticator. Configure DNS or reserve the DHCP address before depending on it.

- `zt status` and `zt network show` work for an operator. Enroll a dedicated read-only key with `sudo bash /usr/share/zentrust/appliance/managed/operator.sh < operator.pub`. This sets one key and replaces any previous operator key. Keep the maintenance key separate.
- `sudo zt network stage` trials a management CIDR. Reconnect and run `sudo zt network confirm` within 90 seconds. Expiry reloads the persisted policy. This operation manages the firewall only. Once local access was changed in the console, it adds the network to those rules for the console and SSH, on every interface.
- The authenticated System page reads `GET /api/v1/appliance`. Its snapshot comes from `zentrust-health.timer`. Check the sample time and review failures. The collector reports local package cache data and backup age. Run `sudo zt inventory` for OS package, unit and socket inventories under `/var/lib/zt-maintenance`. Review the inventory and the application dependency lockfiles together.
- Before maintenance run `sudo zt audit verify` and `sudo zt backup create`. Export the encrypted archive to independent storage. Escrow its passphrase separately. Test restoration into a fresh database on a fenced machine. See [recovery procedures](backup-and-standby.md). Keep the standby promotion hold in force.

## Local access

**System → Local access** lists which computers reach the appliance itself: the console on HTTPS 9443, SSH on port 22 and ping. Only owners in a console session can read or change it. A rule has an IPv4 address or subnet, one interface or every interface, and the services it allows. Everything that no rule allows is blocked. Device enrollment, relays, STUN, mesh traffic, routing and HA use other firewall rules, which this page neither shows nor changes. IPv6 reaches none of the three services except ping.

- The first time, the page shows what setup configured. The file `/etc/nftables.conf` changes only when a change is confirmed. If it was edited by hand in a way the page does not know, the page says so and changes nothing.
- **Test changes** loads the new rules for 90 seconds. The browser then has to connect again; an open connection proves nothing, since the firewall lets it continue. **Keep these rules** works from the computer that started the test, once it has connected again. Without it the saved rules return through a systemd timer that needs neither the console nor the controller. A restart during a test also loads the saved rules.
- A rule that keeps your own address and interface on the console is required. SSH that was turned off at setup stays off. The console and SSH accept private addresses only.
- Updates, network changes and `zt network stage` wait for a running test, and a test waits for them.
- Changes appear in **Activity** as requested, being tested, saved, reverted, expired or refused.
- Locked out all the same, for example after the management network was renumbered: at the VM console, run `sudo zt network stage` with the new network, then `sudo zt network confirm`.

## Direct device access

Devices on the appliance's network connect to its device API on TCP 8443 directly and use the gateways when they cannot. While cloud access is on, the appliance tells them its present private address, also after a new DHCP lease. See [How devices reach the controller](direct-access.md) for approved public addresses, the router port and how to turn it off.

## Product releases

Use an independent Ed25519 signing key off the appliance. Install the verified public PEM at `/etc/zentrust/release.pub` and a single channel name in `/etc/zentrust/channel`. Keep the exact currently installed package as root-only `/var/lib/zt-maintenance/current.deb`. The pilot uses a single pinned key. Changing that key requires a trusted maintenance session.

Run `python3 packaging/deb/sign-appliance.py controller.deb out --channel lab --sequence 1 --schema 17 --key PRIVATE_KEY_PATH` on the offline release host. Use the actual current schema. For a release that upgrades the database, give the version it ends on as `--schema` and the one version it starts from as `--schema-from`; an appliance on any other version refuses it, and so does an appliance whose updater is older than 0.0.53. Increment the sequence on every release, including after rollback. `sign-appliance.py` and the package build both run `packaging/deb/check-migrations.py`, which refuses a package whose migrations differ by a byte from the released ones in `packaging/deb/migrations.sha384`: installed controllers would not start with it. Before signing, also run it against the packages that appliances still run, `python3 packaging/deb/check-migrations.py controller.deb --released OLD.deb ...`, and after a release that adds migrations record them with `python3 packaging/deb/check-migrations.py --record controller.deb` and commit the list. Review artifacts before publication. Serve the resulting channel directory from the configured HTTPS base in `/etc/zentrust/feed` and use `sudo zt update fetch`, or copy the three files into the root-only incoming directory. Controllers cannot access the signing key.

Run `sudo zt update plan`. Record the SHA-256 computed from the independent backup copy in `/var/lib/zt-maintenance/offhost.sha256`. This is an operator attestation. During a maintenance window apply with `sudo zt update apply`. Verify web login, device reconnection, audit integrity and both direct and relay traffic. Expect a short interruption on a single node. Use `sudo zt update rollback` only for the retained previous same-schema package. A schema change requires supervised database recovery: after a database upgrade the way back is the backup saved before it, or `appliance/rollback.sh` with the dump the package made before installing. A database upgrade is refused on an HA pair, where it needs a supervised procedure. Ubuntu updates use separate signed repositories. Schedule required reboots explicitly.

## Release boundaries

The lab build is unsuitable for general distribution. Require signing custody and rotation, a verified encrypted boot and recovery path, an independently reviewed dependency and licensing inventory, native boot tests on each supported hypervisor, restore and failover objectives, staged rollout with monitoring, and operational ownership of security fixes before release.

For isolated encrypted pairs see [encrypted appliance and failover drills](encrypted-pair.md). These procedures are separate from the legacy warm standby workflow.
