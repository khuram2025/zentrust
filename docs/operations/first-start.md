# ZenTrust appliance 0.0.38-1

Use the [current setup handbook](https://zentryc.com/zentrust/setup/) for the complete import, activation and recovery instructions. The public [download form](https://zentryc.com/zentrust/downloads/appliance/) provides a 24-hour download and a separate one-use activation code valid for seven days.

## First start

1. Verify the OVA checksum and signature against the trusted media key. Import it into VMware on a private network. Keep its disk protected. The standard image has no disk encryption. The first installation uses bundled packages and works without internet access.
2. At the VM console, sign in as `setup`. Obtain the initial password privately, repeat it when prompted, then choose a new maintenance password. Typing is hidden. Resume with `sudo zt-setup`.
3. Verify the adapter by MAC address. Select **1** for a reserved lease or **2** for static IPv4. Enter a prefix or mask, gateway and DNS. Press Enter within 90 seconds to save a successful trial. Choose **3** to switch interfaces or **4** for diagnostics.
4. From the same private subnet open the printed HTTPS setup URL on port 9444. Verify the certificate fingerprint on the VM console. Use the single-use pairing code within 15 minutes. After six incorrect entries or expiry restart at the console. Never publish this port.
5. Choose a separate web password of 12–128 characters for `admin`. MFA is optional by default. An account with an authenticator still requires a code. Check the network summary. HTTPS trusts the pairing computer automatically. Add up to eight private addresses or /24 to /32 subnets if needed. SSH is off by default. If enabled, SSH password access is limited to the pairing computer and uses the changed maintenance password.
6. Choose standalone for a single appliance. The HA preparation option defers registration and requires separate commissioning of the standby and witness. The receipt code is optional and separate from browser pairing. Review and finish, then verify the new certificate on port 9443 and sign in. The temporary 9444 service closes.
7. Under **Networks → New network** accept the suggested subnet or enter a private, aligned /16 to /29. Avoid all local, routed and VPN ranges. The internal transport network is selected automatically. Manage a network under **IP management**. Changing a pool can renumber its approved members.
8. If registration was deferred, use **Appliance** to register with the receipt code. Confirm a recent check-in and the TLS pin at [controller lookup](https://zentryc.com/zentrust/find/). Keep the controller ID private. Remote clients still need a route or approved tunnel. Disconnect online before retiring a controller.
9. Request Windows access. Only authorized evaluations can enable the lab MSI. Verify the publisher. Provision a managed profile with a short-lived setup key, approve the device, check inventory and configure health and access rules.

Use `zt status` and `zt network show` for diagnostics. See [managed appliances](managed-appliance.md) for firewall trials and backups. Follow [managed enrollment](standalone-enrollment.md) for signed updates. HA commissioning is separate. Do not clone a provisioned identity.

## Building release media

Use an unprivileged Linux build account with qemu-img, debugfs, dpkg-deb, OpenSSL 3, Python 3 and GNU tar. The builder checks the exact clean Ubuntu 26.04.1 base disk digest before using its fixed partition offset. A different image needs a fresh layout review. Supply a previously signed controller package, its trusted public verification key and the offline dependency directory. Resolve packages against the pinned base's dpkg status from authenticated Ubuntu repositories. Verify a clean offline installation before signing the resulting media. Keep signing material outside the builder. Pass the salted SHA-512 crypt verifier as a separate root-protected input. Keep the password out of source, scripts, command arguments, logs and release notes. The console service expires the initial password and consumes the verifier on first start. SSH access to the setup account remains blocked until the wizard configures the trusted workstation.

```sh
python3 -B appliance/firstboot/test_firstboot.py
mkdir -m 700 output
cd output
bash ../appliance/firstboot/build-ova.sh /path/base.vmdk /path/controller.deb /path/controller.sig /path/evaluation.pub /path/console.hash /path/deps
```

The script builds the OVF, manifest, VMDK and OVA checksum. Verify the manifest and test a fresh import. Sign the approved checksum separately. Do not distribute a test VM, seed ISO, credentials or unsigned build.
