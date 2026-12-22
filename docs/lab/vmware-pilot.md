# VMware pilot runbook: Windows and Linux clients

A reproducible pilot of a ZenTrust lab build on a dedicated VMware
Workstation guest, with one Windows and one Linux client. It is a **lab**
procedure: the CI build is unsigned and has no release key built in (so
signed client updates cannot be tried with it), and nothing here is a
production deployment.

Keep private details out of tickets, chat and commits: the guest's address,
account names, passwords, the backup passphrase and setup keys stay on the
PC and the guest.

## 1. Prerequisites

| What | Why |
| --- | --- |
| A dedicated Ubuntu Server 24.04 or 26.04 guest (amd64, 2+ vCPU, 4 GB RAM, 10 GB free) with nothing else on it | The installer replaces the host firewall (`flush ruleset`), hardens SSH and installs PostgreSQL |
| A VMware snapshot of the guest taken **before** the install, verified complete | The full rollback |
| SSH from the managing PC with a key (not a password), and sudo (with password) on the guest | SSH becomes keys-only; sudo asks for the password once, in the install session |
| The managing PC on the guest's LAN | SSH and the console are allowed only from the guest's own LAN |
| VMware console access to the guest | Recovery if SSH is lost |
| The build: `zentrust-controller_*.deb`, `zentrust-node_*.deb`, the Windows `.msi`, and `SHA256SUMS` | Checked before anything is installed |
| From the repository at the same commit: `lab/vmware/install-lab.sh`, `confirm-ssh.sh`, `undo-access.sh` | The installer and its safety net |
| Client machines: a Windows 10/11 x64 machine and an Ubuntu 24.04/26.04 machine, on any network that can reach the guest's UDP 3478 and TCP 8443 | The pilot clients |

## 2. Stage the build (no privilege)

On the PC, in a dedicated folder (not shared with other projects):

```powershell
# check the downloaded files against SHA256SUMS
Get-FileHash -Algorithm SHA256 .\zentrust-*.deb, .\zentrust-node.msi
ssh <guest> 'mkdir -p ~/zentrust-lab'
scp SHA256SUMS zentrust-controller_*.deb zentrust-node_*.deb lab\vmware\*.sh <guest>:zentrust-lab/
```

The guest checks the files again (`sha256sum -c`) before it changes anything.

## 3. Install (one interactive step, by the owner)

**On the pilot PC, use the launcher**: `Start-ZenTrustLab.cmd`, next to
`Install-ZenTrustLab.ps1` in the staged 0.0.1 folder on the PC (neither is
in this repository). The `.cmd` runs the script with the PowerShell 7 runtime
already on the PC. That runtime is not on the normal PATH, so do not type
`pwsh` yourself. No PowerShell install or execution-policy change is needed.
The launcher is no longer paused. It checks the VM identity, the rollback
snapshot, the checksums and that no install has started, then runs the
install step and the SSH confirmation below.

```powershell
& "<staged folder>\Start-ZenTrustLab.cmd" -CheckOnly   # checks only, changes nothing
& "<staged folder>\Start-ZenTrustLab.cmd"              # the install; waits for a key first
```

- `-CheckOnly` passed through this launcher on 16 December 2026: VM
  identity, rollback snapshot and checksums. The install itself has not
  been run.
- If it says "PowerShell 7 runtime unavailable", an update of the app that
  provides the runtime has moved it. Have the launcher refreshed; nothing on
  the guest has changed at that point.
- **Privileged authentication stays local.** The owner starts the launcher
  and types the guest's sudo password and the new console password in that
  window only. Nobody else runs this step. No password goes into chat, a
  file or a command line, and the guest's sudo policy is not changed (no
  passwordless sudo).
- Run it once. If it stops or reports a failure, leave the guest as it is:
  the launcher refuses a second run once a results folder exists.

Without the launcher, the same step from PowerShell or a terminal:

```powershell
ssh -t <guest> 'bash ~/zentrust-lab/install-lab.sh'; ssh <guest> 'bash ~/zentrust-lab/confirm-ssh.sh'
```

What happens, in order:

1. Without privilege: OS check, checksums, an SSH key is present, the SSH
   session comes from the guest's LAN. Any failure stops here with nothing
   changed.
2. `sudo` asks for the password once, on the terminal (never in a log or
   chat); everything privileged then runs in that one sudo session.
3. The current firewall and SSH settings are saved under
   `/var/backups/zentrust-lab-preinstall-<time>/`, and a timer is armed that
   puts them back: 60 minutes while the install runs (in case it stops
   halfway), re-armed to 10 minutes when it finishes, unless step 6 has
   happened by then.
4. The appliance installer from inside the package runs: PostgreSQL,
   nftables (SSH and console only from the guest's LAN; device ports 8443/TCP
   and 3478/UDP open), SSH keys-only, AppArmor enforce, auditd, the daily
   encrypted backup, unattended security updates (with automatic reboot at
   03:30 guest time). It asks for a **new password for the console owner
   `admin`**, twice.
5. Privileged checks, each printed PASS or FAIL: services active, controller
   answers three times in a row, AppArmor enforces `zt-controller`, firewall
   default drop, SSH keys-only, the backup unit makes a backup, the backup
   opens with its passphrase, it restores into a scratch database and state
   directory (then removed), no ZenTrust AppArmor denials. Then the version
   and the **device pin**.
6. The second `ssh` is a new connection: it proves SSH still works under the
   new firewall and settings, and stands the 10-minute timer down.

Results (no secrets) are in `~/zentrust-lab/results/install-<time>.txt` on
the guest. The backup passphrase is in `/etc/zentrust/backup.passphrase`
(root only): copy it somewhere safe offline.

## 4. Console and first sign-in

```powershell
ssh -N -L 9443:127.0.0.1:9443 <guest>
```

Open `https://127.0.0.1:9443`, accept the self-signed certificate (lab), sign
in as `admin`, and set up TOTP when asked: nothing else is allowed before MFA.

### 4a. Fewer codes to type, without turning MFA off

Every console session needs a second factor. The controller has no setting
that turns this off, and none should be added for the pilot: it would apply
to every build and every user. These supported options make sign-in
quicker, and each can be undone:

| Option | How | Undo |
| --- | --- | --- |
| Passkey (Windows Hello PIN, fingerprint or face). It counts as both factors, so there is no password and no code. | Browsers refuse passkeys on an IP address or with a certificate warning. So first, on the PC only: add a hosts entry for the certificate's name (`zentrust.lab`) pointing at the guest, and trust the controller's certificate for the current user. Open `https://zentrust.lab:9443`, sign in once with password and code, then go to **Sign-in and passkeys** and add a passkey. Next time, choose **Sign in with a passkey**. | Remove the passkey on the same page. Delete the hosts entry and the trusted certificate. |
| Longer sessions | **Settings**, session limits: idle time up to 24 hours (default 30 minutes), session length up to 7 days (default 12 hours). Sign in once a day with the code. | Set both back to 30 minutes and 12 hours. |
| API token for scripted read-only checks | **API tokens**, role `auditor`, expiry 1 day. Use it with `Authorization: Bearer`. Keep it on the PC only. | Revoke the token; it also expires by itself. |

None of these touches the owner account, the authenticator or LDAP/SAML (both stay off).

## 5. Pilot checks

| # | Check | How | Expected |
| --- | --- | --- | --- |
| 1 | Setup keys | Console, Devices, Setup keys: `pilot-win` (tag `pilot`), `pilot-linux` (tag `pilot`) | Keys shown once |
| 2 | Windows enrolment | Install the MSI as administrator (SmartScreen or Smart App Control may warn or block: unsigned lab build). On a VM without a virtual TPM: `msiexec /i zentrust-node.msi ZT_SERVICE_ARGS="up --windows-service"`. Then, in an elevated prompt, `zt-node enrol --controller https://<guest>:8443 --pin <pin> --setup-key <key> --name pilot-win` (add `--tpm platform` before `enrol` when the VM has a TPM). The `ZenTrust` service joins within seconds; `Get-Service ZenTrust`, `zt-node status` | Device listed, state up |
| 3 | Linux enrolment | `sudo apt install ./zentrust-node_*.deb`, `sudo zt-node enrol ...`, `sudo systemctl enable --now zentrust-node` | Device listed, state up |
| 4 | Default deny | No rule yet: ping the other device's 100.64.x.x address | No reply |
| 5 | Allow rule | Rule `tag:pilot -> tag:pilot icmp` | Ping works within seconds; `zt-node status` shows `direct` (or `relay` behind a hard NAT) |
| 6 | Time limit | Rule with "valid until" 2 minutes ahead | Ping stops at that time, even with the guest unreachable |
| 7 | Posture | Posture check: Linux, file `/etc/zt-pilot`, required | Linux device quarantined until the file exists |
| 8 | Quarantine | Console, device, Quarantine / Release | Traffic stops / resumes |
| 9 | Revocation | Revoke the Linux device | Its peers drop it within seconds; its status says revoked |
| 10 | Re-enrol | Enrol the Linux device again with a new key | Works |
| 11 | Backup and restore | Done by the installer (step 3.5) | PASS lines in the results file |
| 12 | Upgrade | `scp` the next lab packages, `sudo apt install ./zentrust-controller_<next>.deb` | Same devices, same pin, service healthy |

Record times and PASS/FAIL in `~/zentrust-lab/results/pilot-<date>.md` (no
addresses or keys).

What a pilot like this does **not** show: NAT traversal across different
networks (both clients are on one LAN unless one is moved), hardware TPM
sealing on the guest (it has no virtual TPM unless one is added in VMware),
code signing, and behaviour under load.

## 5a. Upgrade to 0.0.3 (relay over TLS)

The staged pilot set is 0.0.1 from commit 0259d191. 0.0.3 adds the relay
over TLS (#13) and the fixes in #14. The same upgrade, the mixed-version
combinations and the rollback were run in the disposable lab first
(`docs/lab/results/2026-12-16-upgrade-0.0.3.md`). Keep the 0.0.3 files in a
**separate** directory, for example `~/zentrust-lab/verified-0.0.3`, and
leave the staged 0.0.1 set as it is: it is the rollback package.

Order: VMware snapshot of the guest and of each client VM, then the
appliance, then the Linux client, then the Windows client. Old clients keep
working on the new appliance, and new clients on the old one, so nothing has
to happen at the same moment.

| # | Step | How | Expected |
| --- | --- | --- | --- |
| U1 | Check the files | `sha256sum -c SHA256SUMS` in the 0.0.3 directory. The 0.0.3 files are those of CI run 37 (commit 931177a); their sums, and which tests used exactly these files, are in [the hash record](results/2026-12-16-ci-artifacts-0.0.3.md) | All OK |
| U2 | Appliance | `sudo apt install ./zentrust-controller_0.0.3_amd64.deb` | Console back in about 1.5 minutes; `zt-controller --version` 0.0.3; same pin; same devices; audit chain intact (console, Audit, Verify); SSH session kept |
| U3 | Port 443 | `sudo nft list table inet zentrust_devices_443` | The package added the 443 redirect to the device listener |
| U4 | Linux client | `sudo apt install ./zentrust-node_0.0.3_amd64.deb` | Service restarted, same device, traffic back within seconds |
| U5 | Windows client | As administrator: `msiexec /i zentrust-node.msi`. On a VM **without** a TPM, add `ZT_SERVICE_ARGS="up --windows-service"` once more: 0.0.1 did not save it (0.0.3 does, so later upgrades keep it) | `Get-Service ZenTrust` running, same device, `zt-node --version` 0.0.3 |
| U6 | Relay over TLS | On the Linux client: `echo 'table inet zt_pilot_udpblock { chain out { type filter hook output priority 0; meta l4proto udp drop; } }' \| sudo nft -f -` (this also blocks DNS on that client for the test), wait 30 s, `zt-node status`, ping the Windows client; then `sudo nft delete table inet zt_pilot_udpblock` | `relay_transport: tcp` and ping works; back to `udp` and `direct` within seconds after the delete |

Rollback, if needed:

| What | How |
| --- | --- |
| Appliance | `sudo apt install --allow-downgrades ./zentrust-controller_0.0.1_amd64.deb` from the staged set (same database, keys and devices; the 443 redirect stays and is harmless), or revert the VMware snapshot |
| Linux client | `sudo apt install --allow-downgrades ./zentrust-node_0.0.1_amd64.deb`; the enrolment is kept |
| Windows client | The MSI refuses downgrades: uninstall ZenTrust in Settings, Apps (the enrolment in `C:\ProgramData\ZenTrust` stays), then install the 0.0.1 MSI with the same `ZT_SERVICE_ARGS` as before |

The plain apt downgrade works here because 0.0.1 to 0.0.4 have the same
database schema. 0.0.5 added a database migration, so going back from 0.0.5
or later needs `appliance/rollback.sh` and the dump the 0.0.6 (or later)
package keeps before an upgrade: see
`docs/operations/backup-and-standby.md`, "Upgrades and rollback". The
pilot does not move past 0.0.4 until that has passed the lab upgrade check.

## 5b. Three clients on 0.0.17: enrolment and direct-path proof

Prerequisite: the guest runs controller 0.0.17. All clients use the 0.0.17
client files from the same CI run as the controller (check their SHA-256
first). The example uses `pilot-win` (Windows), `pilot-lnx1` and `pilot-lnx2`
(Linux). Each is a dedicated VM with a fresh snapshot. Setup keys and the pin
stay on the PC and are typed into the VMs. They are never pasted into chat
or tickets.

**Console (owner):**
1. **Overview:** copy the enrol command. It holds the device address and
   the controller's key pin.
2. **Setup keys:** create `pilot` with tag `pilot`, reusable, expiring in
   24 hours. It is shown once. Revoke it when all three clients have
   joined.
3. **Rules:** with no rule, nothing may talk (default deny). Add
   `pilot mesh`, from `tag:pilot` to `tag:pilot`, ports `icmp`. Add
   `tcp:22` or `tcp:3389` later if needed.

**Each client:**
- **Linux:** `sudo apt install ./zentrust-node_0.0.17_amd64.deb`, then
  `sudo zt-node enrol --controller <device address> --pin <pin> --setup-key <key> --name pilot-lnx1`,
  then `sudo systemctl enable --now zentrust-node`.
- **Windows:** in an elevated prompt, install the MSI.
  - Without a virtual TPM: `msiexec /i zentrust-node.msi ZT_SERVICE_ARGS="up --windows-service"`.
  - Then `zt-node enrol ... --name pilot-win`. Add `--tpm platform` before
    `enrol` when the VM has a TPM.
  - Windows Firewall drops unsolicited inbound traffic on the mesh adapter
    too. The mesh rule alone lets Windows reach its peers, but they cannot
    reach it. In the lab, Linux could not ping Windows or connect to it
    until rules like these were added, limited to mesh addresses:
    `New-NetFirewallRule -DisplayName "ZenTrust mesh: ping" -Direction Inbound -Protocol ICMPv4 -IcmpType 8 -RemoteAddress 100.64.0.0/10 -Action Allow`,
    plus one rule per TCP port you mean to offer, for example 3389. Remove
    them after the pilot with `Remove-NetFirewallRule -DisplayName "ZenTrust mesh: *"`.
- **Then:** `zt-node status --text` must say `up`. Linux users outside
  `zentrust-users` need `sudo`.

**Direct-path proof, for every pair, from both ends:**

| # | On | Do | Expected |
| --- | --- | --- | --- |
| M1 | each client | `zt-node peers` | The other two are listed. `PATH` is `direct <address:port>`, not `relay`. `PQ` is `yes`. |
| M2 | each client | `ping` each peer's `ADDRESS` (100.64.x.x), 10 times | No loss. Pings to Windows need the firewall rule above. |
| M3 | each client | `zt-node peers` again | `SENT` and `RECEIVED` grew for both peers. |
| M4 | one client | Restart it: `sudo systemctl restart zentrust-node` on Linux; `Restart-Service ZenTrust` on Windows | Pings resume within about 10 s; the peers show `direct` again. |
| M5 | console | Disable the `pilot mesh` rule | Within seconds, pings fail and `zt-node peers` says no peers. Enable the rule again: traffic returns. |
| M6 | console | Revoke `pilot-lnx2` | The other two drop it within seconds; its own status says `revoked`. Re-enrol it with a new key afterwards. |

How to read `PATH`:
- `direct 10.x.x.x:port` (a LAN address) is expected when the VMs share a
  network.
- `direct <public address>:port` means the path crosses NAT.
- `relay` means traffic flows through the guest. It is correct behind a
  hard NAT, or when UDP between the clients is blocked.
- `relay` between two VMs on the same bridged LAN is a fault. Run
  `zt-node netcheck` on both and keep its output, without addresses.

`relay_transport` in `zt-node status` is a separate thing: how that client
would reach the guest if it had to relay (`udp` on port 3478, or `tcp`, a
TLS connection it opens when the guest's UDP answers stop). It says nothing
about the path to a peer; `PATH` does. Expect `udp` on every client. If a
client shows `tcp` while UDP 3478 to the guest is allowed, and the guest has
more than one network address, the guest may be answering from a different
address than the client asked (the shipped controller listens for UDP on
every address). Note which client and report it; do not change the guest.

The console does not show per-peer paths. The client is where to check
them. On Windows, the tray icon also shows "N peers, M direct".

## 6. Rollback

| Situation | Action |
| --- | --- |
| SSH lost after the install | Wait: 10 minutes after the install the timer restores the old firewall and SSH settings. Or use the VMware console. |
| Undo the access settings by hand | `sudo /usr/local/sbin/zentrust-lab-undo-access /var/backups/zentrust-lab-preinstall-<time> /nonexistent <time>` |
| Remove ZenTrust, keep the guest | `sudo apt purge zentrust-controller`, then the line above; PostgreSQL and the hardening packages stay |
| Back to exactly before the install | VMware: revert to the pre-install snapshot (`ZenTrust-before-lab-install-<date>`). This loses everything since, including pilot results on the guest: copy `~/zentrust-lab/results` off first. |

Clients: Windows, uninstall "ZenTrust" in Settings, Apps; Linux, `sudo
apt purge zentrust-node`.

## 7. Checklist

- [ ] Snapshot taken before the install and verified complete
- [ ] Build files match `SHA256SUMS` on the PC and on the guest
- [ ] Install step: all PASS, version and pin printed
- [ ] New SSH connection confirmed within 10 minutes
- [ ] Backup passphrase copied offline
- [ ] Console: owner signed in with TOTP
- [ ] Windows client enrolled and up
- [ ] Linux client enrolled and up
- [ ] Default deny, allow, time limit, posture, quarantine, revocation, re-enrol
- [ ] Upgrade to 0.0.3 (section 5a): appliance, Linux client, Windows client
- [ ] Relay over TLS with UDP blocked on the Linux client (U6)
- [ ] Three clients on 0.0.17 (section 5b): M1 to M6 on every pair, both ends
- [ ] Results file written; no secrets or addresses in it
- [ ] After the pilot: snapshot revert or clean removal decided

## Console sign-in without MFA (0.0.20 and later, closed labs only)

From 0.0.20, console MFA and the minimum password length are settings. Both
stay as they were after an upgrade (MFA required, 12 characters). To switch
them on the appliance, as root, run the following. Each command is audited.
Passwords are typed at a hidden prompt, never on the command line.

```
ztc() { sudo -u zentrust env ZT_DATABASE_URL='postgres:///zentrust?host=/var/run/postgresql' zt-controller "$@"; }
ztc set-min-password-length 8        # 8 to 128
ztc set-console-mfa off              # users without an authenticator: password alone
ztc set-password --username admin --remove-mfa   # new password; removes the authenticator and passkeys, ends sessions
```

With MFA off, anyone who learns a password controls what that user can, so
use a password that is not used anywhere else. Admins see a banner while it
is off. Turn it on again in Settings (or `ztc set-console-mfa on`): open
password-only sessions stop at once, and their users set up an authenticator.
A user who adds an authenticator on the account page enters its code at every
sign-in, whatever the setting.
