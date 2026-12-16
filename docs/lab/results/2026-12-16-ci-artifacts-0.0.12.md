# The pinned 0.0.12: what was tested and with which files, 16 December 2026

0.0.12 is **commit 59881312aed1726a26d5fb86e9cb47e19697a984** (merge of #47),
main CI run 192 (id 49831122655). It carries every fix for the required
lockdown failure seen in main runs 165 and 168
(`crates/zt-node/tests/windows_service.rs:830`): the status shows a
protection only once it is in force and failed setups are retried (#46),
a saved kill switch is applied again and LAN lockdown removal is checked
(#48), and kill switch removal reports failures (#51). No database
migration since 0.0.10 (schema 11).

Only this commit is the tested 0.0.12. A later main commit that still says
0.0.12 (for example a documentation merge) is not.

## Files of run 192

| File | SHA-256 |
| --- | --- |
| zentrust-controller_0.0.12_amd64.deb | 58c6bc7157de83b6b1bd151a2e73542f0952463b57429b7c59c601bba0314f1a |
| zentrust-node_0.0.12_amd64.deb | 1da35201fad45630505ba9c09b30e9f261ad208e493492b05cd5cc357b07dd5d |
| zentrust-node-0.0.12-1.x86_64.rpm | 17f322cd960b7d134e6c465fc30048aa21065e6e02f70a4edb6252bfced64a56 |
| zentrust-node.msi | 7717c84e6db17512488234e0b7c71489d4e9ce074a40bbcaab50da48e970751b |

All 12 jobs of run 192 passed; the macOS job had no runner on the first
attempt and was re-run alone (the packages were not rebuilt).

BASE files are those recorded for 0.0.10, 0.0.6, 0.0.4 and 0.0.1 in
`2026-12-16-ci-artifacts-0.0.10.md`.

## Results

| Test | Run | Result |
| --- | --- | --- |
| Installed Windows service test (enrolment, traffic through Wintun, exit gateway, kill switch, LAN lockdown, the lockdown the appliance requires) on ten fresh runners, same commit | windows repeat, 49831135895 | **10 of 10 PASS**. It builds its own MSI from the same commit: a85ca8651d36fcb41a7889c0c5e833e9278223dc60230b253fbb55dc1ab0e2a5 (a separate build, not the CI file) |
| Upgrade, compatibility, rollback, then the full acceptance (Linux appliance VM and three clients) and the Windows installer, from 0.0.10 | upgrade check 27 (49837159274), jobs 153560592240 and 153560592743 | Linux **31 of 31 PASS**; rollback was package only (same schema 11), back in 23.5 s. Windows **13 of 13 PASS** |
| The same from 0.0.6 | 28 (49837163392), jobs 153560627163 and 153560626490 | Linux **31 of 31 PASS**; rollback restored the 0.0.6 dump (schema 11 to 7), back in 25.4 s. Windows **13 of 13 PASS** |
| The same from 0.0.4 | 29 (49837169182), jobs 153560630791 and 153560630644 | Linux **31 of 31 PASS**; database restored (11 to 6), 25.0 s. Windows **13 of 13 PASS** |
| The same from 0.0.1 (the files of the staged pilot set) | 30 (49837175248), jobs 153560651902 and 153560668692 | Linux **31 of 31 PASS**; database restored (11 to 6), 25.4 s. Windows **12 of 12 PASS**, with the documented 0.0.1 gap (`--tpm platform` without the service arguments) |

Every Linux job checked the .debs against these sums before use. The RPM
was built and install-tested on AlmaLinux and Fedora in run 192; it is not
part of the upgrade checks.

0.0.10 is superseded by 0.0.12 and stays on hold: it contains the lockdown
issue. 0.0.13 and later need their own checks; these results do not carry
over to them.

## Pilot

No pilot change is proposed. The pilot owner decides on any move from the
staged 0.0.1 set; for the appliance, going back from 0.0.12 to a version
before 0.0.12 uses `appliance/rollback.sh`, which restores the pre-upgrade
database dump when the schema differs
(`docs/operations/backup-and-standby.md`).
