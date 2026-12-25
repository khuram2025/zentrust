# Lab report: what was verified, and where

Lab candidate of 16 December 2026. This report separates four kinds of
evidence, because they prove different things:

| Kind | Meaning |
| --- | --- |
| **Build only** | Compiles, packages and passes unit tests in CI; never run on that platform as a whole system |
| **Simulated** | Real packages on real kernels, but the network around them (NATs, address changes, blocked paths) is built with Linux network namespaces |
| **Real (lab VM)** | Real packages installed by the real installer on a disposable Ubuntu VM, exercised end to end |
| **Real (pilot)** | On the owner's VMware guest and client machines; see [the pilot runbook](vmware-pilot.md) and the pilot results below |

Nothing here is a production deployment. Packages in the lab are built with a
**lab** release key so that signed updates can be tested; they are not
signed release artifacts.

`lab/linux-lab.py` tests a release candidate on one Linux machine: upgrades of
the database and the clients from earlier packages, and gateway checks with
failover. It is **simulated** in the sense above; the packages are unpacked,
not installed, so the installer and the signed update are not part of it.

## 1. Acceptance lab (real packages, disposable VM)

How it is built ([lab/acceptance](../../lab/acceptance)):

- **Appliance:** Ubuntu 26.04.1 LTS cloud image (checksum checked against
  Ubuntu's SHA256SUMS), kernel 7.0.0-48, QEMU with a software TPM 2.0
  (swtpm). Built fresh by `appliance-vm.sh fresh`, which installs the
  `zentrust-controller` package with the installer shipped inside it.
- **Clients:** three Ubuntu 26.04 containers with the `zentrust-node`
  package. Two sit behind NAT A and one behind NAT B; each NAT is a network
  namespace with masquerading that drops unsolicited inbound traffic.
- **Driver:** `acceptance.py` uses the admin API (as an operator would, with
  MFA) and the clients' own status; it writes `results.md` and
  `results.json`.

Result of one uninterrupted run on a freshly installed appliance:
**16 of 16 checks pass** ([full table](results/2026-12-16-acceptance-ubuntu-26.04.md)).

| Check | Kind | Result |
| --- | --- | --- |
| Appliance services, AppArmor enforce, keys sealed to the TPM, systemd exposure 1.6 | real | PASS |
| MFA: no code and wrong code refused, correct code allowed | real | PASS |
| RBAC: auditor reads (200), every write 403, missing CSRF header 403 | real | PASS |
| Enrolment of three clients behind NAT, about 2.4 s each to "up" | real | PASS |
| Direct path through two NATs, post-quantum PSK in use | simulated | PASS |
| Default deny: no rule, no traffic, no peers visible | real | PASS |
| Isolation rule wins over an allow rule (3.2 s) | real | PASS |
| Time limit ends 2.2 s after "valid until", with the controller unreachable | real | PASS |
| Posture check pushed from the appliance: quarantine in 0.3 s, release 29 s after the fix (30 s check interval), manual quarantine | real | PASS |
| Relay fallback when the direct path is blocked (6.7 s), back to direct (1.2 s) | simulated | PASS |
| Roaming: NAT A changes its public address, traffic back in 9.4 s, direct at the new address | simulated | PASS |
| Revocation: peers drop the device in 0.8 s; it reports "revoked" | real | PASS |
| Re-enrolment of the revoked device | real | PASS |
| Backup by the daily unit, database and keys destroyed, restore: same devices, same pin | real | PASS |
| Upgrade: appliance 0.0.1 to 0.0.2 in place (devices kept); client update signed with the lab key, offered, staged in 2.2 s, installed, client runs 0.0.2 | real | PASS |

Notes:

- The client containers have no systemd, so the client is started with the
  same command line as `zentrust-node.service`, and `zt-node apply-update`
  is run by hand where `zentrust-update.path` would start it.
- Roaming runs with one client behind NAT A. With two clients on the same
  UDP port behind one Linux NAT, the NAT maps one of them per destination,
  which looks like a "hard" NAT from outside; the relay is then the correct
  outcome (that case is what the relay check covers).

## 2. Continuous integration (every pull request)

| Job | Kind | What it proves |
| --- | --- | --- |
| fmt, clippy, tests (incl. PostgreSQL tests) | build + unit | Rust code on Linux |
| NAT traversal gate | simulated | Direct paths through NAT types, relay, roaming, a network that drops all UDP (relay over TLS), exit gateway, against a real controller |
| TPM key sealing | real (software TPM) | Seal and unseal with swtpm |
| Appliance checks and Debian packages | real (CI runner, Ubuntu 24.04) | Firewall, AppArmor and systemd files check; packages pass lintian and install; **the real installer runs on the runner**, AppArmor enforces, the daily backup unit works, a restore into an empty database keeps the identity, and no ZenTrust AppArmor denials (`lab/ci/appliance-install.sh`) |
| Admin console, console end to end (Chromium) | real browser | Console builds; signs in with TOTP, registers a passkey with a virtual authenticator and walks the main pages in Chromium |
| Licences, advisories, sources | supply chain | No copyleft beyond MPL-2.0, no known advisories |
| Build windows-latest | build only | Windows client, service and MSI build (unsigned) |
| Build macos-latest | build only | macOS client and package build (unsigned) |

## 3. Bugs the lab found, now fixed

Each was invisible to unit tests and CI before the lab:

1. The controller package created its settings file, so the installer never
   wrote the TPM setting or the appliance name.
2. The installer ran the settings file as a shell script.
3. AppArmor refused the PostgreSQL socket inside the systemd sandbox
   ("disconnected path"); the controller could not start.
4. "Service active" was taken as healthy; a crash loop looked fine.
5. The backup passphrase was printed to the terminal.
6. AppArmor refused the backup folder and the passphrase credential: the
   nightly backup failed.
7. Restore with `--passphrase-file /dev/stdin` was refused by AppArmor (now
   `--passphrase-file -`); `/dev/tty` prompts were refused too.
8. `zt-controller add-update` could not read release files under AppArmor
   (now from `/var/lib/zentrust-releases`).
9. A revoked client kept reporting "up".
10. On Ubuntu 24.04 (OpenSSH 9.6) the hardened SSH settings named an
    ML-KEM key exchange sshd does not know, and the installer left the
    rejected file in place: the next sshd restart would have locked
    everyone out. Now filtered by what the local OpenSSH supports.
11. `sshd -t` failed on machines where sshd had not run yet (`ssh.socket`).
12. The VMware pilot installer hung on Ubuntu 26.04: with sudo-rs, a
    background `sudo -n true` keepalive took the terminal from the
    installer's sudo session and apt-get stopped for good. It now runs one
    foreground sudo for the whole privileged part.
13. The pilot installer's 10-minute access safety net could fire while a slow
    install was still downloading packages, after which the new firewall was
    applied with no safety net left. It is now 60 minutes during the install
    and re-armed for 10 minutes after it.

## 3a. Pilot installer on a disposable VM

`lab/vmware/install-lab.sh` (the step the owner runs on the VMware guest)
was run end to end on a fresh Ubuntu 26.04 VM made by `appliance-vm.sh
bare`, from an interactive SSH session with the passwords typed at the
prompts: all 15 privileged checks passed (services, AppArmor enforce,
default-drop firewall, keys-only SSH, the backup unit, opening the backup,
restore into a scratch database with the owner present, no AppArmor
denials). A new SSH connection then ran `confirm-ssh.sh` and the safety net
stood down. In the earlier run (bug 13) the safety net fired on its own and
restored the saved firewall and SSH settings. The owner's password was in no
results file or log the installer wrote.

## 3b. Upgrade from the staged pilot build to 0.0.3

The upgrade the pilot will do was run in the disposable lab first, on a fresh
appliance installed from the build staged for the pilot (commit 0259d191,
0.0.1). Steps: upgrade the appliance to 0.0.3 with apt, run old clients on
the new controller, mix old and new clients, test the relay over TLS (no UDP,
an HTTPS-only network on port 443, a connection that dies silently), roll
the appliance and a client back to 0.0.1 with apt, move forward again, then
run the full acceptance on the upgraded appliance. Results:
[results/2026-12-16-upgrade-0.0.3.md](results/2026-12-16-upgrade-0.0.3.md).
Everything passed. One step needed a test fix and a rerun.

Those packages were rebuilt in the cloud lab. They come from the same source
as CI's but are not byte-identical. The "upgrade check" workflow
(`.github/workflows/upgrade-check.yml`) repeated the run on GitHub's
disposable runners with the **exact** CI files: run 25 (0.0.1, the staged
pilot build) and run 37 (0.0.3). It used an Ubuntu 26.04 appliance VM and
also tested the two Windows MSIs. Linux passed 29 of 29 and Windows passed
every check. Which test used which file is in
[results/2026-12-16-ci-artifacts-0.0.3.md](results/2026-12-16-ci-artifacts-0.0.3.md).

The upgrade work found these, now fixed in 0.0.3:

14. A relay-over-TLS connection that a network dropped silently was never
    noticed. The read timeout restarted with every keepalive ping. Both ends
    now ping and close the stream after 60 s of silence. The control
    channel's timeout had the same flaw.
15. TCP 443 was open in the appliance firewall, but nothing listened there,
    so an HTTPS-only network could not reach the controller. The firewall
    now redirects 443 to the device listener. The controller package adds
    the redirect to appliances installed before 0.0.3.
16. A Windows MSI upgrade went back to the TPM setting on machines installed
    without a TPM. 0.0.3 saves the arguments. The first upgrade from 0.0.1
    still has to pass them again.

## 4. VMware pilot

See [the runbook](vmware-pilot.md). Results are added here after the pilot.

## 5. Not verified yet

| Item | Status |
| --- | --- |
| Upgrade 0.0.1 to 0.0.3 on the VMware guest and pilot clients | Pending (runbook section 5a); done in the disposable lab only |
| Windows client on a real Windows machine | Build only (CI). Needs a Windows machine for the pilot; the MSI is unsigned, so Smart App Control or WDAC may block it |
| macOS client on a real Mac | Build only (CI) |
| TPM sealing on hardware TPMs (Linux and Windows) | Software TPM only |
| Unattended appliance install with TPM-unlocked encrypted disk | Autoinstall file validated against the schema; not run on hardware |
| Warm standby with streaming replication and keepalived | Scripts checked; not run as a pair |
| Load: 2,000 devices per appliance | Not measured |
| NAT traversal on the internet (carrier-grade NAT, real home and office routers) | Simulated only |

## Remaining

Engineering gaps against the plan (in scope, not built yet):

- Identity: custom admin roles. (OIDC sign-in, passkeys, SCIM 2.0
  provisioning, recent-MFA rules and two-person approval are done; see
  docs/operations/single-sign-on.md and docs/operations/directory-sync.md.)
- Not yet run on disposable machines: the unattended appliance install in a
  VM.

On hold, not for use (owner, 2026-12-16): LDAP or Active Directory sync
(0.0.14) and SAML sign-in (0.0.15). Both are merged and off unless an
administrator configures them; no tests beyond CI. The pilot build 0.0.12
has neither.

0.0.17 (the owner's console theme) carries both, still off. Upgrades to it
from 0.0.1 and from 0.0.12 were tested, with rollback. The owner kept the
same password and authenticator through upgrade, rollback and forward again,
and settings and access rules were unchanged. Files and results are in
[results/2026-12-16-ci-artifacts-0.0.17.md](results/2026-12-16-ci-artifacts-0.0.17.md).

Three-peer mesh on 0.0.17 (build 217, disposable runners, not the pilot):
13 of 13 on three Linux clients behind separate NATs, and 13 of 13 with the
Windows service plus two Linux clients. Every pair was proven direct in both
directions with a 2 MiB transfer counted at both ends; relay fallback,
restarts, policy and revocation were checked too. Findings: Windows Firewall
needs inbound rules for the mesh, a controller with several addresses can
push clients onto relay over TLS, and direct paths take about 50 to 73 s to
return after a client changes network. See
[results/2026-12-16-mesh-0.0.17.md](results/2026-12-16-mesh-0.0.17.md).

0.0.19 (PR #65) fixes answers lost on Windows when a request body arrived
after the headers (0.0.17 lost 24 to 27 of 300 in the lab; 0.0.19 lost none).
Its PR build passed the mesh with five Windows copies, upgrades from 0.0.1
and 0.0.17 with rollback, and the unattended install. See
[results/2026-12-16-0.0.19.md](results/2026-12-16-0.0.19.md).

Deferred by the owner on 2026-12-16 (not being worked on; the existing code
stays):

- macOS: exit gateway, LAN lockdown and kill switch. (Router port mapping
  is done in 0.0.5; LAN lockdown, kill switch and exit gateways on Linux and
  Windows, also when the appliance requires them, by 0.0.11.)
- Mobile clients.
- Warm standby failover: untested, do not rely on it. Reading the
  `appliance/standby` scripts against a two-appliance setup found problems
  that stop a standby from working (fixes parked in draft PR #55). Run a
  single appliance and restore from its encrypted backups.
- The load test toward 2,000 devices.

Outside dependencies (need the owner or a third party):

- Independent security review and penetration test, including the
  cryptography (post-quantum PSK, network lock).
- Code-signing certificates: Windows (EV or Azure Trusted Signing) and an
  Apple Developer ID with notarization.
- A pilot on machines with real TPMs.
- An HSM or offline ceremony for the release signing key.
