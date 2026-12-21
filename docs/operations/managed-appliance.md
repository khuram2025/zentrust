# Managed appliance pilot

## Install and operate

Use a new Ubuntu 26.04 VM. Keep a separate recovery console. Verify the upstream disk checksum through a trusted channel. Use a dedicated build host with Rust, the controller build dependencies, dpkg-dev and a built console. Build the Debian packages with `ZT_DEB_REVISION=1lab1 bash packaging/deb/build.sh`. Keep the controller and console in the same release. Verify the package digest before provisioning.

For internal templates, run `sudo bash packaging/deb/appliance-images.sh cloud.vmdk CLOUD_SHA controller.deb DEB_SHA new-directory` with qemu-utils, xorriso and loop device support. It emits a setup data ISO, VMDK, VHDX and QCOW2 with matching logical contents across the disks. Use VMware OVF Tool on a clean EFI VM definition pointing to the unbooted VMDK to create an OVA. Attach a new NoCloud seed with a unique instance ID and your maintenance public key at deployment. The ISO contains setup files for an existing Ubuntu installation. It cannot boot alone. The pilot cloud images have no disk encryption. Use the reviewed encrypted installation path with a vTPM and offline recovery key for hardware validation. Never export a running or previously provisioned controller as a template.

On a fresh VM review the package reduction with `sudo bash appliance/managed/baseline.sh`. Only apply with `--apply` after inspecting the removal set. Verify the management CIDR includes your workstation. Run `sudo /opt/zentrust/provision` from a trusted template, or use the package and `sudo zt setup`. Record the initial certificate fingerprint over the pinned management channel. Enroll the first owner's authenticator. Configure DNS or reserve the DHCP address before depending on it.

- `zt status` and `zt network show` work for an operator. Enroll a dedicated read-only key with `sudo bash /usr/share/zentrust/appliance/managed/operator.sh < operator.pub`. This sets one key and replaces any previous operator key. Keep the maintenance key separate.
- `sudo zt network stage` trials a management CIDR. Reconnect and run `sudo zt network confirm` within 90 seconds. Expiry reloads the persisted policy. This operation manages the firewall only.
- The authenticated System page reads `GET /api/v1/appliance`. Its snapshot comes from `zentrust-health.timer`. Check the sample time and review failures. The collector reports local package cache data and backup age. Run `sudo zt inventory` for OS package, unit and socket inventories under `/var/lib/zt-maintenance`. Review the inventory and the application dependency lockfiles together.
- Before maintenance run `sudo zt audit verify` and `sudo zt backup create`. Export the encrypted archive to independent storage. Escrow its passphrase separately. Test restoration into a fresh database on a fenced machine. See [recovery procedures](backup-and-standby.md). Keep the standby promotion hold in force.

## Product releases

Use an independent Ed25519 signing key off the appliance. Install the verified public PEM at `/etc/zentrust/release.pub` and a single channel name in `/etc/zentrust/channel`. Keep the exact currently installed package as root-only `/var/lib/zt-maintenance/current.deb`. The pilot uses a single pinned key. Changing that key requires a trusted maintenance session.

Run `python3 packaging/deb/sign-appliance.py controller.deb out --channel lab --sequence 1 --schema 17 --key PRIVATE_KEY_PATH` on the offline release host. Use the actual current schema. For a release that upgrades the database, give the version it ends on as `--schema` and the one version it starts from as `--schema-from`; an appliance on any other version refuses it, and so does an appliance whose updater is older than 0.0.53. Increment the sequence on every release, including after rollback. Review artifacts before publication. Serve the resulting channel directory from the configured HTTPS base in `/etc/zentrust/feed` and use `sudo zt update fetch`, or copy the three files into the root-only incoming directory. Controllers cannot access the signing key.

Run `sudo zt update plan`. Record the SHA-256 computed from the independent backup copy in `/var/lib/zt-maintenance/offhost.sha256`. This is an operator attestation. During a maintenance window apply with `sudo zt update apply`. Verify web login, device reconnection, audit integrity and both direct and relay traffic. Expect a short interruption on a single node. Use `sudo zt update rollback` only for the retained previous same-schema package. A schema change requires supervised database recovery: after a database upgrade the way back is the backup saved before it, or `appliance/rollback.sh` with the dump the package made before installing. A database upgrade is refused on an HA pair, where it needs a supervised procedure. Ubuntu updates use separate signed repositories. Schedule required reboots explicitly.

## Release boundaries

The lab build is unsuitable for general distribution. Require signing custody and rotation, a verified encrypted boot and recovery path, an independently reviewed dependency and licensing inventory, native boot tests on each supported hypervisor, restore and failover objectives, staged rollout with monitoring, and operational ownership of security fixes before release.

For isolated encrypted pairs see [encrypted appliance and failover drills](encrypted-pair.md). These procedures are separate from the legacy warm standby workflow.
