# Which files each test used: 0.0.6, 0.0.4 and 0.0.1 to 0.0.10 (run 163), 16 December 2026

**Status: on hold.** The upgrade checks below all passed, but main's next
CI run (165, at the docs-only merge 4a92099) failed the installed Windows
service test: "the required LAN lockdown let a program reach
192.168.77.1:9" (`crates/zt-node/tests/windows_service.rs:830`, job
153456704663). The same code passed in runs 161, 163 and 164, so it is
intermittent. The likely cause is in the client code shared by Linux and
Windows since #42: the status lists a lockdown the map requires before the
filters are in place, and a failed install is not retried. This 0.0.10
contains that issue and is **on hold**. The fix (#46, with follow-ups in
#48) is tested as 0.0.12, with repeated clean Windows runs, the Linux
acceptance and the upgrade checks, and recorded separately.

Upgrade check with the exact CI packages, nothing rebuilt
(`.github/workflows/upgrade-check.yml`, dispatched on main with
`next_run=49804959815`).

0.0.10 is main at 9858eb4: 0.0.6 plus the appliance's database migrations
0008 to 0011 (recent MFA for rules, server-judged checks, two-person
approval, SCIM directory sync; PRs #24, #27, #29, #35), the Windows tray
icon (#41), the lockdown the appliance requires (#42, #43) and #38.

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
| 0.0.10 | 163 (49804959815) | 9858eb4 | zentrust-controller_0.0.10_amd64.deb | 994fd92b103be299b72f5f4031bb66993f26937a359cf8cd90cd666fb7d1ef12 |
| 0.0.10 | 163 | 9858eb4 | zentrust-node_0.0.10_amd64.deb | 15c3378d0c2b26ebf70855a74ae58834d12a527cb6e5680117026c19969cdef4 |
| 0.0.10 | 163 | 9858eb4 | zentrust-node.msi | 369244f26b59cc04ecb207e2827817381b71cbaa25df967074003918661a8780 |
| 0.0.10 | 163 | 9858eb4 | zentrust-node-0.0.10-1.x86_64.rpm | e63461b8b53aad22c084b11e6875e0629cdaa56ad39317ade68b238163da0dc7 (built, not part of this check) |

The Linux jobs checked every .deb against the run's sums before use.

## Results

| Upgrade check run | From | Linux appliance and clients | Windows client installer |
| --- | --- | --- | --- |
| 22 (49807799747) | 0.0.6 | **31 of 31 PASS** (job 153456506547) | **13 of 13 PASS** (job 153456507190) |
| 23 (49807804748) | 0.0.4 | **31 of 31 PASS** (job 153456517822) | **13 of 13 PASS** (job 153456518548) |
| 24 (49807809038) | 0.0.1 | **31 of 31 PASS** (job 153456535802) | **12 of 12 PASS** (job 153456536050), with the documented 0.0.1 gap |

Rollback across the migrations, all three with `appliance/rollback.sh`:

| From | Dump the upgrade kept | Rollback | Back after |
| --- | --- | --- | --- |
| 0.0.6 | `zentrust-db_0.0.6_schema7_…` | schema 11 to 7: database restored, same pin, 3 devices, user, audit chain intact | 24.1 s |
| 0.0.4 | `zentrust-db_0.0.4_schema6_…` | schema 11 to 6: database restored, same identity | 24.6 s |
| 0.0.1 | `zentrust-db_0.0.1_schema6_…` | schema 11 to 6: database restored, same identity | 23.6 s |

## Pilot

No pilot change is proposed. The staged pilot route (0.0.1 to 0.0.3 or
0.0.4) has no migration; its plain apt rollback is still right.
