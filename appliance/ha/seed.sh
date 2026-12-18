#!/bin/bash
# Reseed a fenced PostgreSQL node. The caller supplies a peer-specific
# .pgpass and CA certificate. Keep the previous cluster for recovery.
set -euo pipefail
[[ $EUID == 0 && $# == 2 ]]
version=$1
host=$2
[[ $version =~ ^[0-9]+$ && $host =~ ^[0-9.]+$ ]]
cd /
[[ ! -e /run/zt-ha-active ]]
! systemctl is-active --quiet zentrust-controller || exit 1
exec 9>/run/zt-ha.lock
flock -n 9
dir=/var/lib/postgresql/$version
cfg=/etc/postgresql/$version/main
[[ -d $dir/main && ! -L $dir/main && -s $cfg/peer.crt && -s /var/lib/postgresql/.pgpass ]]
[[ $(findmnt -no SOURCE /) == /dev/mapper/ztroot ]]
systemctl stop "postgresql@$version-main"
[[ ! -e $dir/main/postmaster.pid ]]
stage=$(mktemp -d "$dir/seed.XXXXXXXX")
chown postgres:postgres "$stage"
runuser -u postgres -- pg_basebackup -D "$stage" -R -X stream --no-password --checkpoint=fast \
  -d "host=$host user=ztrepl application_name=ztstandby sslmode=verify-full sslrootcert=$cfg/peer.crt passfile=/var/lib/postgresql/.pgpass connect_timeout=6"
[[ -f $stage/standby.signal && $(cat "$stage/PG_VERSION") == "$version" ]]
runuser -u postgres -- "/usr/lib/postgresql/$version/bin/pg_verifybackup" "$stage"
saved="$dir/fenced-${stage##*.}"
[[ ! -e $saved ]]
mv -T "$dir/main" "$saved"
if ! mv -T "$stage" "$dir/main"; then
    mv -T "$saved" "$dir/main"
    exit 1
fi
echo auto > "$cfg/start.conf"
systemctl daemon-reload
systemctl start "postgresql@$version-main"
for _ in {1..25}; do
  if runuser -u postgres -- psql -XAt -c "SELECT pg_is_in_recovery() AND EXISTS (SELECT 1 FROM pg_stat_wal_receiver WHERE status='streaming')" | grep -qx t; then
    logger -t zt-ha "Replica verified and streaming. Old cluster retained under $saved"
    exit 0
  fi
  sleep 1
done
echo "Replication unavailable. Leave this node fenced." >&2
exit 1
