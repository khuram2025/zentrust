#!/usr/bin/env bash
# Makes this appliance the warm standby of PRIMARY: a streaming replica of
# its PostgreSQL and a copy of its keys, with the controller stopped and
# disabled until promote.sh runs.
#
#   sudo setup-replica.sh --primary 10.0.0.11 --service-address 10.0.0.10 \
#        --backup latest.ztbackup [--password-file FILE] [--passphrase-file FILE]
#
# Run prepare-primary.sh on the primary first. --backup is a recent backup of
# the primary (for its keys); --password-file holds the replicator password,
# --passphrase-file the primary's backup passphrase. Without them it asks.
# Nothing is deleted: this appliance's own database and state directory are
# kept beside the new ones, named *.before-standby-<time>.
set -euo pipefail
cd /
here=$(cd "$(dirname "$0")" && pwd)
primary="" service="" backup="" pwfile="" ppfile=""
usage() { sed -n '2,13p' "$0"; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --primary) primary=$2; shift 2 ;;
    --service-address) service=$2; shift 2 ;;
    --backup) backup=$2; shift 2 ;;
    --password-file) pwfile=$2; shift 2 ;;
    --passphrase-file) ppfile=$2; shift 2 ;;
    *) usage ;;
  esac
done
ip4='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
[[ $primary =~ $ip4 && $service =~ $ip4 && -n $backup ]] || usage
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -r $backup ]] || { echo "cannot read $backup" >&2; exit 1; }
if [[ -n $pwfile ]]; then pw=$(head -n1 "$pwfile"); else read -rsp "Replicator password: " pw; echo; fi
if [[ -n $ppfile ]]; then pp=$(head -n1 "$ppfile"); else read -rsp "The primary's backup passphrase: " pp; echo; fi
stamp=$(date -u +%Y%m%dT%H%M%SZ)
ver=$(find /etc/postgresql -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort -V | tail -1)
data=/var/lib/postgresql/$ver/main
new=$data.standby-new

# the backup first: a wrong passphrase stops here, before anything changes
restore_in=/var/backups/zentrust/standby-keys-$stamp.ztbackup
install -m 0600 -o zentrust -g zentrust "$backup" "$restore_in"
trap 'rm -f "$restore_in"' EXIT
printf '%s' "$pp" | runuser -u zentrust -- zt-controller inspect-backup --passphrase-file - "$restore_in" >/dev/null \
  || { echo "the backup does not open with that passphrase" >&2; exit 1; }

# libpq's password file for the postgres user: pg_basebackup now, and the
# replica's WAL receiver whenever it reconnects
pghome=$(getent passwd postgres | cut -d: -f6)
esc=${pw//\\/\\\\}; esc=${esc//:/\\:}
touch "$pghome/.pgpass"
chown postgres:postgres "$pghome/.pgpass"
chmod 0600 "$pghome/.pgpass"
grep -v "^$primary:5432:replication:replicator:" "$pghome/.pgpass" >"$pghome/.pgpass.tmp" || true
printf '%s:5432:replication:replicator:%s\n' "$primary" "$esc" >>"$pghome/.pgpass.tmp"
chown postgres:postgres "$pghome/.pgpass.tmp"
chmod 0600 "$pghome/.pgpass.tmp"
mv "$pghome/.pgpass.tmp" "$pghome/.pgpass"
unset pw esc

"$here/allow-peer.sh" --peer "$primary"

echo "copying the primary's database (TLS, slot zentrust_standby)"
rm -rf "$new"
runuser -u postgres -- pg_basebackup -d "host=$primary port=5432 user=replicator sslmode=require" \
  -D "$new" -S zentrust_standby -R -X stream --checkpoint=fast

systemctl disable --now zentrust-controller
systemctl stop postgresql
mv "$data" "$data.before-standby-$stamp"
mv "$new" "$data"
systemctl start postgresql
# the replica answers once it has replayed the copy, then streams
streaming() { [[ $(runuser -u postgres -- psql -qtAX -c "SELECT status FROM pg_stat_wal_receiver" 2>/dev/null) == streaming ]]; }
for _ in $(seq 180); do streaming && break; sleep 1; done
if ! streaming; then
  echo "the replica does not stream from $primary after 3 minutes" >&2
  pg_lsclusters >&2 || true
  echo "this copy: $("/usr/lib/postgresql/$ver/bin/pg_controldata" "$data" | grep -i 'system identifier')" >&2 || true
  echo "the end of its log:" >&2
  tail -n 40 "/var/log/postgresql/postgresql-$ver-main.log" >&2 || true
  exit 1
fi

"$here/bind-service-address.sh" --address "$service"
echo "restoring the controller's keys"
set -a
# shellcheck source=/dev/null
. /etc/zentrust/controller.env
set +a
kept="$data.before-standby-$stamp"
if [[ -d /var/lib/zentrust ]] && [[ -n $(ls -A /var/lib/zentrust) ]]; then
  mv /var/lib/zentrust "/var/lib/zentrust.before-standby-$stamp"
  kept+=" and /var/lib/zentrust.before-standby-$stamp"
fi
install -d -o zentrust -g zentrust -m 0700 /var/lib/zentrust
printf '%s' "$pp" | runuser -u zentrust -- env ${ZT_TPM:+ZT_TPM="$ZT_TPM"} \
  zt-controller restore --keys-only --state-dir /var/lib/zentrust --passphrase-file - --in "$restore_in"
unset pp
echo "standby ready: PostgreSQL streams from $primary; the controller stays stopped until promote.sh runs"
echo "kept this appliance's earlier $kept; delete them once the pair works"
