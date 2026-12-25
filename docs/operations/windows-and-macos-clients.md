# Installing the Windows and macOS clients

## Windows

### Downloading from Devices

With a console role, open **Devices** and choose **Download Windows agent**.
The x64 MSI includes the setup wizard, service, desktop manager and tray icon.
The label shows the agent version, which can differ from the controller version.
Hover over the button to see the expected SHA-256. Keep unsigned lab builds
inside the test environment.

An appliance administrator provisions this optional manual download under
`installers/` in the controller state directory. Place `windows-x64.msi`
and a matching `windows-x64.json` there, outside the public console directory.
Limit access to the controller service account and administrators. The JSON
object contains these fields.

| Field | Value |
| --- | --- |
| `version` | Three numeric version components separated by dots |
| `size` | File size in bytes, up to 64 MiB |
| `sha256` | Hex SHA-256 from the trusted build record |
| `lab_only` | Boolean. Set to true for an unsigned lab build |

Verify the installer source and signing status before publishing it. At startup
the controller checks the size, file header and hash, then keeps those verified
bytes in memory. Restart the controller after replacing or withdrawing the files.
If the files are absent or invalid, the download stays hidden. This manual
download never offers a release to automatic updaters. Re-provision it after
restoring a controller backup.

### Interactive setup and network access

1. Run the MSI as a local administrator. Choose TPM protection on devices
   with a working TPM. For machines without one, choose Windows software
   protection. Keep the same key provider on upgrades and reinstalls.
2. Open **ZenTrust** from Start. Enter the device API address, the controller
   key pin verified with your administrator, a unique device name and a
   single-use setup key. Alternatively, use the browser enrollment below.
   A network ID cannot enroll a new computer by itself.
3. In **Networks**, create a network and copy its 16-digit hexadecimal ID.
   On the enrolled computer, enter the ID in **Join a network** and select
   **Request access**. The equivalent command for software keys is
   `zt-node --tpm software join <network-id>`. Under **Networks**, approve
   or reject the request. A network manager can also add an approved device.
4. Select **Create a network rule**. The source and destination will both
   use `network:<network-id>` for access between members. Grant only the
   protocol and ports needed. To require an application, define a Windows
   check under **Device health** using its exact display name and optionally
   a minimum numeric version. Attach that check to the rule. Platform-specific
   checks apply only to devices on that platform. Use a Windows-only membership
   list if access must be limited to managed Windows machines.
5. Open a member under **Devices** to verify its health results, inventory,
   allowed peers and ports. In Windows, use the tray or `zt-node peers` to
   distinguish a direct connection from a relay. A direct connection depends
   on UDP reachability. Windows Firewall must also permit the intended traffic.

Networks use a shared overlay address space. Membership is a policy selector.
Existing rules still apply, including broad grants. Removing a membership
withdraws its grants. Remove all rule references before deleting a network.

For a routed destination, advertise the subnet on a Linux gateway using
`--advertise-route <CIDR>`, approve the route under **Devices**, then create
a rule from the network to `net:<CIDR>`. Verify OS forwarding, firewall
isolation and the return path. Recheck Linux forwarding after withdrawing
the last route. Keep the overlay and destination address ranges distinct.

Open **Devices → a Windows device → Software**. The supported Windows
agent reads machine-wide uninstall entries from the native and 32-bit
registry views. It excludes marked system components, deduplicates by
display name and version and reads up to 4,096 entries. Per-user installs,
portable applications, store apps and entries without a display name may
be absent. Older uninstall records may outlive the program they describe.

The client attempts to report at startup and hourly. The time shown is
controller receipt time. A missing report, a failed lookup, an empty
report and a stale report have distinct labels. After two hours, use the
snapshot only for history. Wait for a fresh report before using **Create
check** from an application row. Unknown versions cannot satisfy a minimum
version. A presence-only check can still match the exact product name.

Review **Health** for assigned checks. The agent samples inventory separately
for software checks on the controller's policy schedule. A new software
report by itself proves neither compliance nor current access. The two-hour
display warning has no effect on enforcement. A compromised client can
misreport data. Per-user collection and independent software attestation
would each require additional work.

Use **Installed apps** to remove ZenTrust. The protected identity directory
remains so reinstalling can reuse it. Revoke retired devices in the console.

### Peers and their connections

**View** beside the number of peers lists every device this computer may reach: whether it is connected directly or through the relay, the round trip of a direct connection, and why a device is on the relay. Choose a device to read what to change. **No answer** means that nothing came from it for three minutes. The list never shows addresses.

### Command-line setup

1. Install `zentrust-node.msi` (as an administrator). It installs
   `C:\Program Files\ZenTrust\zt-node.exe`, the Wintun driver and the
   `ZenTrust` service, and creates `C:\ProgramData\ZenTrust` readable by
   SYSTEM and Administrators only.
2. Enrol from an administrator prompt, for example
   `zt-node --tpm platform enrol --controller https://zentrust.example.com:8443 --pin sha256/...`.
   Without `--user` or `--setup-key` it shows a code to enter in the
   console under My devices. The service notices the enrolment within a
   few seconds and joins the mesh.
3. `zt-node status` shows the node's state. Any user signed in at the
   computer can run it; only the service can answer it (a program posing
   as the service is refused).
4. A ZenTrust icon in the notification area (`zt-tray.exe`, started at
   every sign-in) shows each signed-in user whether the device is
   connected, its peers, the exit gateway and the protections in force,
   and can copy the device's mesh address. It only reads the status and
   needs no administrator. `zt-tray --print` prints the same summary.

Keys are sealed to the TPM by default. On a machine without a TPM, select
the software provider for both installation and enrollment.

    msiexec /i zentrust-node.msi ZT_SERVICE_ARGS="--tpm software up --windows-service"
    zt-node --tpm software enrol --controller https://zentrust.example.com:8443 --pin sha256/...

Logs: `C:\ProgramData\ZenTrust\node.log`. Mass deployment: the MSI is
silent-install friendly (`/qn`) for Intune, SCCM or Group Policy.

### Router port mapping

The managed **ZenTrust Connect** Windows service starts its node with
`up --port-mapping off`. It requests no PCP, NAT-PMP or UPnP router
lease. A local Windows UDP firewall rule does not create a router mapping.
Direct connections may still work using outbound traffic. Check
**Monitor → Connections** for the reported direct or relay path.

The standalone `zt-node up` command defaults to automatic mapping. For a
manually configured node, use `zt-node up --port-mapping off` to disable
it. The managed client has no controller switch to enable automatic mapping.
An opt-in setting would need separate approval and router tests for lease
renewal, fallback and cleanup at disconnect and uninstall.

### Exit gateway, kill switch and LAN lockdown

The options of `zt-node up` work as on Linux (see linux-client.md); on
Windows they go into `ZT_SERVICE_ARGS`, after `up`, for example:

    msiexec /i zentrust-node.msi ZT_SERVICE_ARGS="--tpm platform up --windows-service --exit-node gw1 --kill-switch"

- `--exit-node NAME` sends internet traffic (IPv4 and IPv6) into the
  tunnel through routes on `zt0`; the client's own connections to the
  controller, relay and peers stay on the physical network.
- `--kill-switch` adds Windows Filtering Platform filters that refuse
  connections to the mesh (and, with an exit gateway, to the internet)
  unless they use the tunnel. They are persistent: they stay while the
  service is stopped and across reboots, until the service starts without
  the option or an administrator runs `zt-node lockdown off`.
- `--lan-lockdown` refuses traffic to and from private, link-local and
  multicast addresses outside the tunnel while the service runs. DHCP,
  DNS and IPv6 neighbour discovery still work, and `zt-node.exe` itself
  can still reach a controller or peers on the local network.

`zt-node lockdown status` shows what is in place. Uninstalling the MSI
removes both sets of filters; upgrading keeps them.

## macOS

1. Install `zentrust-node.pkg`. It installs `/usr/local/bin/zt-node` and the
   launch daemon `com.zentrust.node`.
2. Enrol: `sudo zt-node enrol --controller https://... --pin sha256/...`.
   launchd starts the client as soon as the enrolment exists.
3. `sudo zt-node status`.

Logs: `/Library/Logs/ZenTrust/node.log`. State:
`/Library/Application Support/ZenTrust` (root only). Gateway mode
(advertising routes) is Linux only.

## Linux

`apt install ./zentrust-node_*.deb`, enrol with `sudo zt-node enrol ...`
(add `--tpm device:/dev/tpmrm0` on builds with TPM support), then
`sudo systemctl enable --now zentrust-node`. Members of the
`zentrust-users` group can run `zt-node status` without sudo.
