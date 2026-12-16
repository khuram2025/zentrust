# 0.0.17 (owner console theme): what was tested and with which files, 16 December 2026

0.0.17 is the owner's light console theme (#57) on top of 0.0.15. Its
database schema is 12 (migration 0012, LDAP sync, merged in 0.0.14). It
contains LDAP sync and SAML sign-in, both on hold and off unless an
administrator configures them. It does not contain custom admin roles
(#53, on hold).

Two builds of 0.0.17 exist, from the same code:

- **PR build:** the PR head 4af2f81 (CI run 217, id 49858371664).
- **Main build:** the merge b47accd (main CI run 223, id 49864817781).

The only difference between the two commits is documentation: README.md,
docs/lab/README.md and docs/operations/backup-and-standby.md, from #56.
Both sets of files passed the same upgrade checks. Use one set; do not mix
files from the two.

## Files

| File | PR build, run 217 | Main build, run 223 |
| --- | --- | --- |
| zentrust-controller_0.0.17_amd64.deb | fa6a6cc41a76c677d20a9e32086db9f44df66f823b7e89dd3c95cfacb71b9300 | 8876680e505746895baab6bf8f8c2a7c4d2aff279d13d7d8c7ebf271f7fbd0b0 |
| zentrust-node_0.0.17_amd64.deb | 136edd153654297f6d341b594db50687afb8c7f18751238734cb84c6f6a782b1 | 5bb464ac93af95a01942446af8555d4c42c54e54fecbd8457b57bb84bd219b23 |
| zentrust-node-0.0.17-1.x86_64.rpm | a7aca3b08530abb66cf3cebd89e0b24b6e33de6b579f97222724a53ccadb5894 | a33e37e5dd3233625673563f5a61c41f19e6cb6ec40c9c70e740cbb3fbe4242d |
| zentrust-node.msi | 01dcd44ebdd6b3069213299befcf100ca52478f689b113945eb3f33b9d2bfd46 | d2b64a34b76ad74a2c39828f1753f30e2463a33f1f9afb3eeaab09c8e67b4653 |

Both runs passed every CI job. On run 223 the macOS job got no runner on
its first attempt and was re-run alone; the packages were not rebuilt.

The BASE files are recorded in two places:

- 0.0.12 in `2026-12-16-ci-artifacts-0.0.12.md`;
- 0.0.1, the staged pilot set, in `2026-12-16-ci-artifacts-0.0.10.md`.

## What the upgrade checks prove

From #59 onward, each Linux upgrade check checks the following at three
points: after the upgrade, after the rollback, and after going forward
again.

- **Controller identity:** the controller's identity pin is unchanged.
- **Devices, users and roles:** all kept.
- **Audit chain:** intact.
- **Settings:** every setting both versions know is unchanged. Going to the
  newer version, no setting may disappear.
- **Access rules:** unchanged.
- **Owner sign-in:**
  - the owner signs in with the same password and the same authenticator
    (TOTP) secret;
  - sign-in with the password but no code is refused.

## Results

| Test | Run, jobs | Linux (appliance VM and three clients) | Windows installer |
| --- | --- | --- | --- |
| PR build, from 0.0.12 | upgrade check 41 (49860673034), jobs 153644306271 and 153644305463 | **31 of 31 PASS**; database restored (schema 12 to 11), 25.8 s | **13 of 13 PASS** |
| PR build, from 0.0.1 | 42 (49860677796, attempt 2), jobs 153650419260 and 153650424184 | **31 of 31 PASS**; database restored (12 to 6), 25.4 s | **12 of 12 PASS**, with the documented 0.0.1 gap (`--tpm platform` without the service arguments) |
| PR build, from 0.0.1, owner, settings and rules checks | 44 (49864476608), jobs 153657841028 and 153657841817 | **31 of 31 PASS**; 12 settings unchanged; owner signed in with the same authenticator; 23.8 s | **12 of 12 PASS** |
| PR build, from 0.0.12, owner, settings and rules checks | 45 (49864480089), jobs 153657856375 and 153657855746 | **31 of 31 PASS**, 25.7 s | **13 of 13 PASS** |
| Main build, from 0.0.1, owner, settings and rules checks | 50 (49869584487), jobs 153675888809 and 153675889359 | **31 of 31 PASS**, 24.7 s | **12 of 12 PASS** |
| Main build, from 0.0.12, owner, settings and rules checks | 51 (49869589174), jobs 153675904782 and 153675905762 | **31 of 31 PASS**, 24.0 s | **13 of 13 PASS** |

Every Linux job checked the .debs against these sums before use. The RPM
was built and install-tested on AlmaLinux and Fedora in both CI runs. It is
not part of the upgrade checks.

Run 42's first Linux attempt failed in setup, before any
ZenTrust step. Runs on #59 failed the same way when archive.ubuntu.com
served a `resolute-updates` index in the middle of a mirror sync. Since
#59, the lab's appliance VM and client images use the CI runner's Ubuntu
mirror. Before the installer runs, the lab waits for clean apt indexes.

## Going back from 0.0.17

The rollback runs `appliance/rollback.sh` with the older controller package.

- The database is restored from the dump taken just before the upgrade
  (schema 12 back to 11 or 6).
- Anything changed in the console after the upgrade is lost.
- The newer database is kept as `zentrust_before_rollback_<time>` until an
  administrator drops it.

## Pilot

No pilot change is made from here. The pilot owner decides on any move from
the staged 0.0.1 set, and takes the VM snapshot and the backup first.
