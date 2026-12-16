# Which files each test used: 0.0.4 and 0.0.1 to 0.0.6 (run 144), 16 December 2026

Upgrade check with the exact CI packages, nothing rebuilt
(`.github/workflows/upgrade-check.yml`, dispatched on main with
`next_run=49794205400` and `base_run=49757218896` (0.0.4) or
`base_run=49718865266` (0.0.1)).

0.0.6 is the combined build of main at 4bf82bd: the shared Windows build
fix (#39), port mapping (0.0.5), the first database migration since 0.0.1
(`0007_sso_subject`), the appliance rollback across migrations (#40), and
the Windows exit gateway, self-update, pipe access and lockdown (#30, #34,
#36, #37), plus #31, #32 and #38.

## Files

| Version | CI run | Commit | File | SHA-256 |
| --- | --- | --- | --- | --- |
| 0.0.1 | 25 (49718865266) | 0259d191 | zentrust-controller_0.0.1_amd64.deb | 44b6556453c8e95d01d66c589cfa582575a65455799b074e37b4bfd3cb5d6a7e |
| 0.0.1 | 25 | 0259d191 | zentrust-node_0.0.1_amd64.deb | 91e14a0d568531a4ce193b5f1465f2fe8307d9b8b8ada03cd33e7e72c8c08641 |
| 0.0.1 | 25 | 0259d191 | zentrust-node.msi | 9a731e8be11a1bcb2e3f47846f51fe19b5534531f137ebd0cd8c053bb8051ead |
| 0.0.4 | 49 (49757218896) | 948f63d | zentrust-controller_0.0.4_amd64.deb | 68449dfe2571d99aeab6ec47e8432c22a9d9bb95feca021356728b6a252bd1ed |
| 0.0.4 | 49 | 948f63d | zentrust-node_0.0.4_amd64.deb | 34fdaa838ab3fa41ab63504b68b9dc169aecf8b3444015c53d0e8ef1f76187f7 |
| 0.0.4 | 49 | 948f63d | zentrust-node.msi | 92e28bbc242cff36d1a90026bcc050845574e6e50d639606fdf75371e57d32ad |
| 0.0.6 | 144 (49794205400) | 4bf82bd | zentrust-controller_0.0.6_amd64.deb | 4b70b61f663a43cbc723171b16bb93c2be21987a474eb1554e9896b5e8e41803 |
| 0.0.6 | 144 | 4bf82bd | zentrust-node_0.0.6_amd64.deb | f6d0cd75336dd359d81849de5081895bce5cc586dcce72a50e13f13704bdbf50 |
| 0.0.6 | 144 | 4bf82bd | zentrust-node.msi | 1e13d040ed24e51df3544a82addb4a7a3f635c11dd290ea32c73d2fd95c681e2 |
| 0.0.6 | 144 | 4bf82bd | zentrust-node-0.0.6-1.x86_64.rpm | f77ec93fa3823c5255a0a3fc5af13d3ecdc46cef76d6877c325bc389d4b3b60d (built, not part of this check) |

The Linux jobs checked every .deb against these sums before use
(`sha256sum -c`); the Windows job from 0.0.1 annotated both MSI sums.

## Results

| What | Where | Result |
| --- | --- | --- |
| Linux, 0.0.4 to 0.0.6: appliance VM (Ubuntu 26.04.1, KVM, software TPM) and three clients behind NATs; upgrade, old clients, the secure_boot kind on 0.0.4 clients, mixed clients, relay over TLS, rollback, forward again, full acceptance | Run 49797990433, job 153433995258 | **31 of 31 PASS** |
| Linux, 0.0.1 to 0.0.6, same steps (0.0.1 clients are quarantined for the newer kind) | Run 49797994141, job 153422424727 | **31 of 31 PASS** |
| Windows, 0.0.4 to 0.0.6: no-TPM install, upgrade with and without the service arguments, downgrade refused, rollback by uninstall and reinstall | Run 49797990433, job 153433999222 | **All checks PASS**; 0.0.4 saved the arguments, so the upgrade without them kept `--tpm software` |
| Windows, 0.0.1 to 0.0.6 | Run 49797994141, job 153422424205 | **All checks PASS**; the documented 0.0.1 gap (`--tpm platform` without the arguments) still holds |

## The rollback across a database migration

0.0.5 was the first version with a database migration since 0.0.1, and its
upgrade check failed the appliance rollback from both baselines (runs
49784645321 and 49784648984): after `apt install --allow-downgrades` the
older controller refused the migrated database. From 0.0.6 the package keeps
a root-only database dump before every upgrade and the rollback is
`/usr/share/zentrust/appliance/rollback.sh` (PR #40,
`docs/operations/backup-and-standby.md`, "Upgrades and rollback").

In both runs:

- The upgrade kept `zentrust-db_<base>_schema6_<time>.pgdump`, root only.
- The rollback saw schema 7 against the dump's 6, restored the dump, kept
  the newer database under another name (dropped afterwards as the runbook
  says) and installed the older package. 0.0.4 was back in 23.6 s, 0.0.1
  in 24.9 s. The pin, the 3 devices, the user and the audit chain were the
  same as before the upgrade (12 entries, 13 after the rollback's own
  activity, chain intact). A 0.0.6 client and a BASE client talked directly
  at once, and the daily backup ran.
- Forward to 0.0.6 again applied the migration again, and the acceptance
  run on the upgraded appliance passed.

## Pilot

The staged pilot route (0.0.1 to 0.0.3 or 0.0.4) has no migration, so its
plain apt rollback is still right. Moving the pilot to 0.0.6 or later would
use `rollback.sh` for the appliance; no pilot change is proposed here.

Still pending on real machines (owner): the VMware pilot install and the
two pilot VMs; Windows 10/11 with a hardware TPM; an unsigned MSI under
Smart App Control.
