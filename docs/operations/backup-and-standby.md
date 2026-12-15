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

## Warm standby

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
