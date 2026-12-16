#!/usr/bin/env bash
# Prepares this appliance to be the primary of a warm standby pair:
#   - PostgreSQL also listens on --listen (the appliance default is the local
#     socket only); this restarts PostgreSQL and the controller once;
#   - the standby may stream from it as the "replicator" role, over TLS with
#     a password (scram-sha-256);
#   - a replication slot keeps the WAL the standby still needs, at most 4 GB
#     (a standby that is away longer must be set up again);
#   - the host firewall lets the standby in (allow-peer.sh);
#   - the relay and STUN listener use the service address, the one keepalived
#     moves (bind-service-address.sh).
# Safe to run again, for example on a promoted standby before the old
# primary is rebuilt as the new standby.
#
#   sudo prepare-primary.sh --listen 10.0.0.11 --standby 10.0.0.12 \
#        --service-address 10.0.0.10 [--password-file FILE]
#
# Without --password-file it asks for the replicator password. Give the same
# password to setup-replica.sh on the standby.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
listen="" standby="" service="" pwfile=""
usage() { sed -n '2,19p' "$0"; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --listen) listen=$2; shift 2 ;;
    --standby) standby=$2; shift 2 ;;
    --service-address) service=$2; shift 2 ;;
    --password-file) pwfile=$2; shift 2 ;;
    *) usage ;;
  esac
done
ip4='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'
[[ $listen =~ $ip4 && $standby =~ $ip4 && $service =~ $ip4 ]] || usage
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
if [[ -n $pwfile ]]; then
  pw=$(head -n1 "$pwfile")
else
  read -rsp "Password for the replicator role: " pw; echo
  read -rsp "Again: " pw2; echo
  [[ $pw == "$pw2" ]] || { echo "passwords differ" >&2; exit 1; }
fi
[[ ${#pw} -ge 16 ]] || { echo "use a replicator password of at least 16 characters" >&2; exit 1; }
psql_q() { runuser -u postgres -- psql -qtAX "$@"; }
[[ $(psql_q -c "SELECT pg_is_in_recovery()") == f ]] || { echo "this PostgreSQL is a replica: promote it first" >&2; exit 1; }
[[ $(psql_q -c "SHOW ssl") == on ]] || { echo "PostgreSQL has TLS off; replication needs it" >&2; exit 1; }

# the role; the password goes to psql on standard input, never on a command line
q=${pw//\'/\'\'}
{
  echo "SELECT 'CREATE ROLE replicator' WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'replicator') \\gexec"
  printf "ALTER ROLE replicator WITH REPLICATION LOGIN PASSWORD '%s';\n" "$q"
} | runuser -u postgres -- psql -qX -v ON_ERROR_STOP=1 >/dev/null
unset pw pw2 q
psql_q -c "SELECT pg_create_physical_replication_slot('zentrust_standby', true) WHERE NOT EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name = 'zentrust_standby')" >/dev/null

# who may replicate, and where PostgreSQL listens
hba=$(psql_q -c "SHOW hba_file")
line="hostssl replication replicator $standby/32 scram-sha-256"
grep -qxF "$line" "$hba" || printf '# warm standby (prepare-primary.sh)\n%s\n' "$line" >>"$hba"
conf_dir=$(dirname "$(psql_q -c "SHOW config_file")")/conf.d
conf=$conf_dir/95-zentrust-standby.conf
want=$(printf "# Written by prepare-primary.sh: the warm standby streams from here.\nlisten_addresses = '%s'\nmax_slot_wal_keep_size = '4GB'\n" "$listen")
if [[ ! -f $conf || $(cat "$conf") != "$want" ]]; then
  printf '%s\n' "$want" >"$conf"
  chmod 0644 "$conf"
  echo "restarting PostgreSQL to listen on $listen"
  systemctl restart postgresql
  systemctl try-restart zentrust-controller
else
  systemctl reload postgresql
fi
"$here/allow-peer.sh" --peer "$standby"
"$here/bind-service-address.sh" --address "$service"
echo "primary ready: the standby at $standby may replicate from $listen:5432"
