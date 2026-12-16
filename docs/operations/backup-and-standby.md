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

A standby appliance keeps a streaming replica of the primary's PostgreSQL and
a copy of the controller's keys, with its controller stopped and disabled.
keepalived holds the controller's service address (the address the name
devices enrol with resolves to) on the primary, and moves it to the standby
when the primary stops answering or its controller stops; `promote.sh` then
promotes the database and starts the controller there.

The scripts are in `/usr/share/zentrust/appliance/standby/`. The examples
use 10.0.0.11 for the primary, 10.0.0.12 for the standby and 10.0.0.10 for
the service address; all three are on the network devices reach.

1. Install both appliances with `install.sh`, both with the service
   address: `--name` (or a DNS name that resolves to it) and `--public-ip`.
2. On the primary (asks for a new replicator password of at least 16
   characters, or takes `--password-file`):

   ```sh
   sudo /usr/share/zentrust/appliance/standby/prepare-primary.sh \
        --listen 10.0.0.11 --standby 10.0.0.12 --service-address 10.0.0.10
   ```

   PostgreSQL then also listens on 10.0.0.11 (restarted once, and the
   controller with it), and only the standby may replicate from it, over
   TLS with that password. A replication slot keeps the changes the standby
   has not received yet, at most 4 GB: a standby that is away longer must be
   set up again. The host firewall lets the standby in for replication and
   VRRP (`/etc/zentrust/nftables.d/standby.nft`).
3. Take a backup on the primary and copy it to the standby, for the keys:
   `sudo systemctl start zentrust-backup.service`, then the newest file in
   `/var/backups/zentrust`.
4. On the standby (asks for the replicator password and the primary's
   backup passphrase, or takes `--password-file` and `--passphrase-file`):

   ```sh
   sudo /usr/share/zentrust/appliance/standby/setup-replica.sh \
        --primary 10.0.0.11 --service-address 10.0.0.10 --backup latest.ztbackup
   ```

   It checks the passphrase first, copies the primary's database, waits
   until the replica streams, and writes the primary's keys (sealed to the
   standby's own TPM when it has one). Its own earlier database and state
   directory are kept beside the new ones as `*.before-standby-<time>`.
5. Install keepalived on both (`apt install keepalived`) with
   `appliance/standby/keepalived.conf.example` as
   `/etc/keepalived/keepalived.conf`: priority 150 on the primary, 100 on
   the standby, the same password, the service address and the interface.
   Start it on the primary first.

Both scripts also bind the relay and STUN listener (UDP 3478) to the service
address (`bind-service-address.sh`): bound to every address, its replies
would leave from the appliance's own address, which the NATs in front of
devices drop.

Failover takes a few seconds for keepalived plus the devices' reconnect
backoff (at most 30 seconds). Devices keep their tunnels while the
controller is away: their maps stay valid for the map lifetime (12 hours by
default), so a failover does not interrupt traffic between devices. The
standby has the same keys, so the same pin, and every user, device, rule,
API token and audit entry, up to the last change the replica received.

After a failover the old primary must not come back as a primary: keepalived
is set to `nopreempt`, so a recovered primary does not take the address back
by itself. Rebuild it as the new standby: stop keepalived on it, run
`prepare-primary.sh` on the new primary (with its own address and the old
primary's), then `setup-replica.sh` on the old primary pointing at the new
one, and start keepalived again.

Upgrades: upgrade the standby first (its controller stays stopped and
disabled; an upgrade keeps that), then the primary. An upgrade of the
primary restarts its controller, which keepalived may count as a failure if
it takes longer than about 6 seconds; stop keepalived on the standby while
the primary upgrades and start it again after.

keepalived cannot tell a dead primary from a network split between the two
appliances: put them on the same switch, and if the standby takes over
while the primary still runs, rebuild the primary as the standby as above.

`lab/ci/standby-check.sh` tests all of this on two appliance VMs (see
`.github/workflows/standby-check.yml`).
