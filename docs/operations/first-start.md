# ZenTrust appliance 0.0.37-3

Use the [current setup handbook](https://zentryc.com/zentrust/setup/) for the complete import, activation and recovery instructions. The public [download form](https://zentryc.com/zentrust/downloads/appliance/) provides a 24-hour download and a separate one-use activation code valid for seven days.

## First start

1. Verify the signed checksum with the trusted evaluation public key. Import the OVA as a new VM on a private network that can reach Ubuntu package mirrors, time, DNS and Zentryc. Keep its disk protected. This image has no disk encryption.
2. Open the VM console and sign in as `setup`. Obtain the initial password privately from the deployment administrator. Enter it at the local VM console. Type it again when prompted for the current password and replace it. Password prompts show no characters.
3. Follow the local wizard or resume with `sudo zt-setup`. Select the adapter by MAC address. Use a reserved IPv4 lease or a static address, gateway and DNS. Confirm the static trial within 90 seconds.
4. Set the trusted management computer's IPv4 address, a separate private /24 for devices and a unique web password. Review the plan before typing `INSTALL`. Once provisioned, `sudo zt-setup` shows the current management URL. Keep this address stable.
5. Verify the printed fingerprints. From that computer, use SSH as `setup` on port 22 or open HTTPS on port 9443 as `admin`. Enroll MFA. Password SSH is scoped to the trusted computer. Root login stays disabled.
6. In **Appliance**, register using the private receipt code. Confirm a recent check-in. Use [controller lookup](https://zentryc.com/zentrust/find/) to verify the device endpoint on port 8443. This discloses the private endpoint and TLS pin to holders of the controller ID. Clients need a route or an approved tunnel. Keep the ID private. Disconnect while online before retiring an evaluation.
7. Request Windows access. Only authorized evaluations can enable the lab MSI. Verify the publisher and provision a managed profile with a short-lived setup key. Approve the device in **Devices**. Check its inventory, apply **Health policies** and validate **Access rules** on a test network.

Use `zt status` and `zt network show` for diagnostics. See [managed appliances](managed-appliance.md) for firewall trials and backups. Follow [managed enrollment](standalone-enrollment.md) for signed updates. HA commissioning is separate. Do not clone a provisioned identity.

## Building release media

Use an unprivileged Linux build account with qemu-img, debugfs, dpkg-deb, OpenSSL 3, Python 3 and GNU tar. The builder checks the exact clean Ubuntu 26.04.1 base disk digest before using its fixed partition offset. A different image needs a fresh layout review. Supply a previously signed controller package and its trusted public verification key. Keep signing material outside the builder. Pass the salted SHA-512 crypt verifier as a separate root-protected input. Keep the password out of source, scripts, command arguments, logs and release notes. The console service expires the initial password and consumes the verifier on first start. SSH access to the setup account remains blocked until the wizard configures the trusted workstation.

```sh
python3 -B appliance/firstboot/test_firstboot.py
mkdir -m 700 output
cd output
bash ../appliance/firstboot/build-ova.sh /path/base.vmdk /path/controller.deb /path/controller.sig /path/evaluation.pub /path/console.hash
```

The script builds the OVF, manifest, VMDK and OVA checksum. Verify the manifest and test a fresh import. Sign the approved checksum separately. Do not distribute a test VM, seed ISO, credentials or unsigned build.
