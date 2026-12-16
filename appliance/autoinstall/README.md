# Unattended appliance install

`user-data` (with an empty `meta-data`) installs Ubuntu Server for a ZenTrust
appliance without anyone at the console: full-disk encryption unlocked by
the TPM, SSH keys only, and snapd masked. Replace the placeholders listed at
the top of `user-data` first. Then run `appliance/install.sh` after the first
boot. `lab/ci/autoinstall-check.sh` tests the whole path on a disposable VM.

## Systems installed with this file before 0.0.18

Before 0.0.18, the file passed the disk passphrase inline in a late command.
The installer logs every late command and copies its logs onto the installed
system, so the recovery passphrase is in plain text, readable by root, in
`/var/log/installer` (`subiquity-server-debug.log*` and
`installer-journal.txt`). On such a system:

1. Add a new recovery passphrase, then remove the old one:
   `sudo cryptsetup luksAddKey <device>`, then
   `sudo cryptsetup luksRemoveKey <device>` (it asks for the old one). Find
   `<device>` with `sudo blkid -t TYPE=crypto_LUKS -o device`. Keep the
   TPM (clevis) slot; check it afterwards with
   `sudo clevis luks list -d <device>`.
2. Delete the two installer logs:
   `sudo rm -f /var/log/installer/subiquity-server-debug.log* /var/log/installer/installer-journal.txt`.

Do this from a console or SSH session you can recover from, with a backup or
VM snapshot first. An appliance installed another way, such as
`install.sh` on an existing Ubuntu server, is not affected.
