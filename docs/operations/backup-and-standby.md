# Backups, restore and standby

## Daily encrypted backups

`appliance/install.sh` turns on `zentrust-backup.timer`, which runs every
night at about 02:15 and keeps the newest 14 files in `/var/backups/zentrust`.
A backup holds every table of the controller's database and its keys and
certificates, encrypted with ChaCha20-Poly1305 under a key derived from the
passphrase in `/etc/zentrust/backup.passphrase` (Argon2id, 64 MiB). The
installer creates that passphrase and prints it once: keep it offline,
because a backup cannot be opened without it.

The keys inside a backup are unsealed, so a backup can rebuild the
controller on new hardware. Treat backup files as secrets even though they
are encrypted, and copy them off the appliance (for example with a pull from
your backup server, so the appliance holds no credentials for it).

Check a backup at any time:

```sh
sudo -u zentrust zt-controller inspect-backup /var/backups/zentrust/<file>
```

Make one by hand:

```sh
sudo -u zentrust zt-controller backup --out /var/backups/zentrust/manual.ztbackup
```

## Restore onto a new appliance

1. Install the appliance with `appliance/install.sh` but do not create users.
2. Stop the controller and empty its state:
   `systemctl stop zentrust-controller; rm /var/lib/zentrust/*`.
3. Recreate an empty database: `sudo -u postgres dropdb zentrust;
   sudo -u postgres createdb -O zentrust zentrust`.
4. Restore (it refuses a database that has users or a state directory that
   has keys):

   ```sh
   sudo -u zentrust --preserve-env=ZT_TPM zt-controller restore --in backup.ztbackup
   ```

   With a TPM (`ZT_TPM` in `/etc/zentrust/controller.env`) the keys are
   sealed to the new appliance's TPM as they are written.
5. Start the controller. Devices reconnect by themselves: the controller has
   the same keys, so the same pin, and network map serials are based on time,
   so devices accept the new controller's maps.

The audit trail keeps its hash chain across a restore (the restore adds a
`controller.restore` entry), so `zt-controller verify-audit` still passes.

## Upgrades and rollback

Upgrade the controller with apt: `sudo apt install ./zentrust-controller_<version>_amd64.deb`.
The service restarts on the new version with the same database, keys and
devices. A new version may add database migrations (0.0.5 added the first
since 0.0.1). The new controller applies them when it starts, and an older
controller then refuses that database ("the database has migration N from a
newer controller"). So a plain `apt install --allow-downgrades` of the older
package is not a way back once migrations were added.

From 0.0.6 the package keeps a dump of the database before every upgrade, in
`/var/backups/zentrust-pre-upgrade` (root only, the newest five; an upgrade
that cannot make the dump stops before it changes anything). To go back:

```sh
sudo /usr/share/zentrust/appliance/rollback.sh ./zentrust-controller_<older>_amd64.deb
```

It compares the database's migrations with the dump taken when the upgrade
from `<older>` happened:

- Same schema: only the package changes. Nothing is lost.
- Newer schema: it asks, stops the controller, keeps the current database
  under the name `zentrust_before_rollback_<time>`, restores the dump,
  installs the older package and starts it. Whatever changed since that
  upgrade (devices enrolled, rules, users, audit entries) is lost; devices
  enrolled since then enrol again. Keys, certificates and `/etc/zentrust`
  are not touched, so the pin stays the same. Drop the kept database once
  the appliance works: `sudo -u postgres dropdb zentrust_before_rollback_<time>`.

If no dump from `<older>` exists (an upgrade with a package before 0.0.6),
restore a backup made on `<older>` as in "Restore onto a new appliance",
or revert the VM snapshot taken before the upgrade. If someone already
downgraded with apt and the controller refuses the database, install the
newer package again (the database still fits it), then run `rollback.sh`.

Take a VM snapshot before an upgrade anyway: it is the only way back for the
operating system and PostgreSQL themselves.

## Warm standby

> Deferred by the owner on 2026-12-16: the warm standby is untested and must
> not be relied on. Reading these scripts against a two-appliance setup found
> problems that stop a standby from taking over (fixes parked in draft
> PR #55). Run a single appliance and restore from its encrypted backups
> (above) if it is lost.

A standby appliance keeps a streaming replica of the primary's PostgreSQL and
a copy of the controller's keys, with its controller stopped. keepalived
moves the controller's service address to it when the primary stops
answering, and `promote.sh` then promotes the database and starts the
controller.

1. Install both appliances with `install.sh`, using the same `--name`.
2. On the primary, allow replication from the standby (see the header of
   `appliance/standby/setup-replica.sh`).
3. On the standby:

   ```sh
   sudo /usr/share/zentrust/appliance/standby/setup-replica.sh \
        --primary 10.0.0.11 --backup latest.ztbackup
   ```

4. Install keepalived on both, from
   `appliance/standby/keepalived.conf.example` (priority 150 on the primary,
   100 on the standby, same password).

Failover takes a few seconds for keepalived plus the devices' reconnect
backoff (at most 30 seconds). Devices keep their tunnels while the
controller is away: their maps stay valid for the map lifetime (12 hours by
default), so a failover does not interrupt traffic between devices.

After a failover the old primary must not come back as a primary: rebuild it
as the new standby with `setup-replica.sh` pointing at the new primary.
keepalived is set to `nopreempt` so a recovered primary does not take the
address back by itself.
