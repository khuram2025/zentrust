#!/usr/bin/env bash
# Makes this appliance a warm standby of PRIMARY: a streaming replica of its
# PostgreSQL and a copy of its keys, with the controller stopped.
#
#   sudo setup-replica.sh --primary 10.0.0.11 --backup latest.ztbackup
#
# On the primary first: create a replication role and allow this host, e.g.
#   sudo -u postgres psql -c "CREATE ROLE replicator REPLICATION LOGIN PASSWORD '...'"
#   echo "hostssl replication replicator 10.0.0.12/32 scram-sha-256" >> pg_hba.conf
#   and listen_addresses = '10.0.0.11' (the appliance default is the socket only)
set -euo pipefail
primary="" backup=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --primary) primary=$2; shift 2 ;;
    --backup) backup=$2; shift 2 ;;
    *) sed -n '2,12p' "$0"; exit 2 ;;
  esac
done
[[ -n $primary && -n $backup ]] || { sed -n '2,12p' "$0"; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
systemctl disable --now zentrust-controller
ver=$(find /etc/postgresql -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sort -V | tail -1)
data="/var/lib/postgresql/$ver/main"
systemctl stop postgresql
rm -rf "$data"
echo "copying the primary's database (asks for the replicator password)"
sudo -u postgres pg_basebackup -h "$primary" -U replicator -D "$data" -R -X stream -P --checkpoint=fast
systemctl start postgresql
echo "restoring the controller's keys (asks for the backup passphrase)"
set -a
# shellcheck source=/dev/null
. /etc/zentrust/controller.env
set +a
install -d -o zentrust -g zentrust -m 0700 /var/lib/zentrust
sudo -u zentrust --preserve-env=ZT_TPM zt-controller restore --keys-only --state-dir /var/lib/zentrust --in "$backup"
echo "standby ready: PostgreSQL replicates from $primary; the controller stays stopped until promote.sh runs"
