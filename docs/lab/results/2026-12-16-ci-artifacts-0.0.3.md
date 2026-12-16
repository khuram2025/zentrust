# Which files each test used: 0.0.1 (run 25) and 0.0.3 (run 37), 16 December 2026

The pilot uses the CI artifacts. The cloud upgrade lab cannot download them,
so it rebuilt the packages from the same source. That build is
**not byte-identical**, so its results speak for the source, not for these
exact files. The "upgrade check" workflow repeated the same run on GitHub's
disposable runners with the exact files, downloaded by run id.

## The files

| Version | CI run | Commit | File | SHA-256 |
| --- | --- | --- | --- | --- |
| 0.0.1 | 25 (49718865266) | 0259d191 | zentrust-controller_0.0.1_amd64.deb | 44b6556453c8e95d01d66c589cfa582575a65455799b074e37b4bfd3cb5d6a7e |
| 0.0.1 | 25 | 0259d191 | zentrust-node_0.0.1_amd64.deb | 91e14a0d568531a4ce193b5f1465f2fe8307d9b8b8ada03cd33e7e72c8c08641 |
| 0.0.1 | 25 | 0259d191 | zentrust-node.msi | 9a731e8be11a1bcb2e3f47846f51fe19b5534531f137ebd0cd8c053bb8051ead |
| 0.0.3 | 37 (49743259789) | 931177a | zentrust-controller_0.0.3_amd64.deb | 6d65ccc5dc182c1a1dc367c38ff4acf3dd0d5eca06f44fb1bc37d62205d6f265 |
| 0.0.3 | 37 | 931177a | zentrust-node_0.0.3_amd64.deb | 3d0b72812edf2b9dc6c3f8ce9b11692e9571db0da84ad123f3fdbeee83bdcd72 |
| 0.0.3 | 37 | 931177a | zentrust-node.msi (unsigned) | aa31b4fd8d708e607fb0eb054b302ae1973239fbd4642167ce42df7424572f1d |

Artifact zips from run 37: debian-packages
`cd0ca71d11218ed764e3aacca088256695d2959aa15ff32f0b99c5c33b9f395d`,
zentrust-node-windows
`b5389716b1ef4c235c88fee3cc9e21507a30d38f00c6a053910db414a3e5dea6`. The
0.0.3 files staged on the pilot PC were checked against these.

The cloud lab's own builds of the same versions, which are different bytes,
are listed in [2026-12-16-upgrade-0.0.3.md](2026-12-16-upgrade-0.0.3.md).

## Evidence for these exact files

| Test | Where | Files | Result |
| --- | --- | --- | --- |
| Linux: upgrade, compatibility, relay over TLS, rollback, forward, full acceptance (29 steps) | Upgrade check run 49748541529, job "appliance and Linux clients": an Ubuntu 26.04.1 appliance VM (KVM, software TPM) installed from the 0.0.1 controller package with its own installer, and Ubuntu 26.04 clients behind namespace NATs | The four .debs above | **29 of 29 PASS** |
| Windows: install 0.0.1 without a TPM, upgrade to 0.0.3, downgrade refused, rollback by uninstall and reinstall, the 0.0.1 gap | Same run, job "Windows client installer" (Windows Server, hosted runner, no TPM) | Both MSIs above | **All checks PASS**; gap confirmed |
| 0.0.3 MSI: install, service, ACL on the state folder, upgrade to a higher-numbered test copy, refused downgrade, rollback | CI run 37, job "build windows-latest", on the file it then uploaded | 0.0.3 MSI | PASS |
| 0.0.3 controller package: real installer, AppArmor, backup, restore, 443 redirect | CI run 37, job "appliance checks and Debian packages" (Ubuntu 24.04 runner) | 0.0.3 controller .deb | PASS |

Linux timings with the exact files:

- The appliance upgrade from 0.0.1 to 0.0.3 kept the pin, the 3 devices,
  the user and the audit chain, and added the 443 redirect.
- Relay over TLS without UDP after 21.9 s.
- HTTPS-only network: enrolment on 443 and traffic 28.1 s later.
- A silently dead relay connection was noticed in 61.4 s and was back
  2.2 s after TCP returned.
- The rollback of the appliance and a client kept their identity and
  enrolment.
- Then the full acceptance ran: RBAC, default deny, isolation, time limit,
  posture, relay, roaming, revocation, re-enrol, backup and restore.

Windows: an upgrade from 0.0.1 **without** `ZT_SERVICE_ARGS` installs and
starts, but with `--tpm platform`. On a machine without a TPM, pass the
arguments again on that first upgrade (runbook, U5). 0.0.3 saves them for
later upgrades.

## Still not covered for these files

- The VMware guest and the two pilot VMs: nothing has been installed there
  yet.
- Windows 10 or 11 desktop, a hardware TPM, and a real Windows enrolment
  with tunnel traffic. The Windows tests above stop at the installer and the
  service, because the controller and clients in these tests are Linux.
- Code signing: the MSI is unsigned, so SmartScreen, Smart App Control or
  WDAC may warn or block on the pilot VM.
