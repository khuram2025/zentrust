# Which files each test used: 0.0.3 (run 37) to 0.0.4 (run 49), 16 December 2026

Upgrade check with the exact CI packages, nothing rebuilt
(`.github/workflows/upgrade-check.yml`, dispatched with
`base_run=49743259789`, `next_run=49757218896`).

## Files

| Version | CI run | Commit | File | SHA-256 |
| --- | --- | --- | --- | --- |
| 0.0.3 | 37 (49743259789) | 931177a | zentrust-controller_0.0.3_amd64.deb | 6d65ccc5dc182c1a1dc367c38ff4acf3dd0d5eca06f44fb1bc37d62205d6f265 |
| 0.0.3 | 37 | 931177a | zentrust-node_0.0.3_amd64.deb | 3d0b72812edf2b9dc6c3f8ce9b11692e9571db0da84ad123f3fdbeee83bdcd72 |
| 0.0.3 | 37 | 931177a | zentrust-node.msi | aa31b4fd8d708e607fb0eb054b302ae1973239fbd4642167ce42df7424572f1d |
| 0.0.4 | 49 (49757218896) | 948f63d | zentrust-controller_0.0.4_amd64.deb | 68449dfe2571d99aeab6ec47e8432c22a9d9bb95feca021356728b6a252bd1ed |
| 0.0.4 | 49 | 948f63d | zentrust-node_0.0.4_amd64.deb | 34fdaa838ab3fa41ab63504b68b9dc169aecf8b3444015c53d0e8ef1f76187f7 |
| 0.0.4 | 49 | 948f63d | zentrust-node.msi | 92e28bbc242cff36d1a90026bcc050845574e6e50d639606fdf75371e57d32ad |

Run 49 artifacts expire on 16 March 2027.

## Results

| What | Where | Result |
| --- | --- | --- |
| Linux: appliance VM (Ubuntu 26.04.1, KVM, software TPM) installed from the 0.0.3 controller package, three 0.0.3 clients behind NATs; upgrade, old clients on the new controller, a check kind old clients do not know, mixed clients, relay over TLS (no UDP, HTTPS only, dead connection), rollback of appliance and client, forward again, the new check kinds on 0.0.4 clients, then the full acceptance | Run 49759827972 (main) and 49760830986 (branch of this record), job "appliance and Linux clients" | **31 of 31 PASS** in both |
| Windows: install 0.0.3 without a TPM, upgrade to 0.0.4 with and without the service arguments, downgrade refused, rollback by uninstall and reinstall | Run 49760830986, job "Windows client installer" (hosted runner, no TPM) | **All checks PASS** |
| Windows, the 0.0.1 baseline (gap still checked) | Run 49760839656 (0.0.1 run 25 to 0.0.3 run 37) | **All checks PASS**; 0.0.1 saved no arguments, so that upgrade installs `--tpm platform` |

Run 49759827972's Windows job failed on a stale assertion: it expected
the 0.0.1 gap from a 0.0.3 baseline. 0.0.3 had saved the arguments, so the
upgrade kept `--tpm software up --windows-service` and exited 0, which is
correct. The check now asserts the right outcome for each baseline
generation (PR #18) and pull requests run both pairs.

Highlights from the Linux run:

- Old clients and a new check kind: a required `secure_boot` check was
  left out of the 0.0.3 clients' maps; they were quarantined with
  "client 0.0.3 cannot run secure_boot checks; needs 0.0.4", took the new
  map (serial went up, connection kept) and were released 3.1 s after the
  check was removed.
- 0.0.4 clients reported `secure_boot`, `tpm`, `screen_lock` and `domain`
  (lab containers: legacy BIOS, no TPM, no graphical session, no domain).
- Relay over TLS without UDP after 21.9 s; HTTPS-only enrolment to
  traffic 28.0 s; a silently dead relay connection noticed in 61.4 s.
- Appliance upgrade and rollback kept the pin, the 3 devices, the user and
  the audit chain.

Still pending on real machines (owner): the VMware pilot install and the
two pilot VMs; Windows 10/11 with a hardware TPM; an unsigned MSI under
Smart App Control.
