#!/usr/bin/env bash
# Puts the appliance back on an older zentrust-controller package.
#
#   sudo /usr/share/zentrust/appliance/rollback.sh [--yes] [--keep-database] zentrust-controller_<version>_amd64.deb
#
# A newer controller may have added database migrations, and the older one
# refuses to start on a database with migrations it does not know. So when
# the database has migrations newer than the dump that the package took just
# before the upgrade from that version (/var/backups/zentrust-pre-upgrade),
# the database goes back to that dump: whatever changed since that upgrade
# (devices enrolled, rules, users, audit entries) is lost. The newer
# database is kept under another name until you drop it. When the schema is
# the same, only the package changes and nothing is lost.
#
# Keys, certificates, the backup passphrase and /etc/zentrust are not
# touched. Run it on the appliance console or over SSH; the management
# firewall and SSH are not changed.
#
#   --yes            do not ask before restoring the database
#   --keep-database  only change the package (when you know both versions
#                    have the same database schema and no dump exists)

# All of it is read before it runs: installing the older package replaces this file.
main() {
  set -euo pipefail
  local yes=0 keep=0 deb=""
  while (($#)); do
    case $1 in
      --yes) yes=1 ;;
      --keep-database) keep=1 ;;
      -h | --help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; return 0 ;;
      -*) die "unknown option $1" ;;
      *) [[ -z $deb ]] || die "give one package"; deb=$1 ;;
    esac
    shift
  done
  [[ $EUID -eq 0 ]] || die "run as root (sudo)"
  [[ -n $deb && -f $deb ]] || die "give the older zentrust-controller .deb to go back to"
  deb=$(realpath "$deb")
  local pkg target installed
  pkg=$(dpkg-deb -f "$deb" Package)
  target=$(dpkg-deb -f "$deb" Version)
  [[ $pkg == zentrust-controller ]] || die "$deb is $pkg, not zentrust-controller"
  installed=$(dpkg-query -W -f='${Version}' zentrust-controller 2>/dev/null) || die "zentrust-controller is not installed"
  dpkg --compare-versions "$target" le "$installed" || die "$target is newer than the installed $installed; upgrade with apt instead"

  local url db
  url=$(sed -n 's/^ZT_DATABASE_URL=//p' /etc/zentrust/controller.env | tail -n 1)
  case $url in
    postgres:///* | postgresql:///*) db=${url#*:///}; db=${db%%\?*} ;;
    *) ((keep)) || die "the database is not on this machine: restore it yourself, then run again with --keep-database" ;;
  esac

  local dumps=/var/backups/zentrust-pre-upgrade dump="" now_schema=0 dump_schema=0 restore=0
  if ((!keep)); then
    now_schema=$(schema "$db")
    # newest dump taken while $target was installed
    dump=$(find "$dumps" -maxdepth 1 -name "zentrust-db_${target}_schema*_*.pgdump" -printf '%f\n' 2>/dev/null | sort -t_ -k4 | tail -n 1 || true)
    if [[ -z $dump ]]; then
      die "no database dump from $target in $dumps. If $target and $installed have the same
database schema, run again with --keep-database. Otherwise restore a backup made on
$target (docs/operations/backup-and-standby.md) or revert the VM snapshot."
    fi
    dump_schema=${dump#*_schema}
    dump_schema=${dump_schema%%_*}
    dump=$dumps/$dump
    ((now_schema > dump_schema)) && restore=1
  fi

  echo "zentrust-controller $installed -> $target"
  if ((restore)); then
    echo "The database has migrations up to $now_schema; $target knows up to $dump_schema."
    echo "It goes back to $(basename "$dump"): changes made since that upgrade are lost."
    if ((!yes)); then
      local answer
      read -r -p "Type yes to continue: " answer || die "nothing changed (no answer; --yes skips the question)"
      [[ $answer == yes ]] || die "nothing changed"
    fi
  else
    echo "The database schema is the same ($now_schema): only the package changes."
  fi

  systemctl stop zentrust-controller.service
  local kept=""
  if ((restore)); then
    kept="${db}_before_rollback_$(date -u +%Y%m%d%H%M%S)"
    psql_admin -v db="$db" -v kept="$kept" <<'SQL' >/dev/null
SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = :'db' AND pid <> pg_backend_pid();
ALTER DATABASE :"db" RENAME TO :"kept";
SQL
    # root reads the dump; pg_restore creates the database with its old owner
    if ! runuser -u postgres -- pg_restore --exit-on-error --create -d postgres <"$dump"; then
      psql_admin -v db="$db" -v kept="$kept" <<'SQL' >/dev/null || true
DROP DATABASE IF EXISTS :"db";
ALTER DATABASE :"kept" RENAME TO :"db";
SQL
      systemctl start zentrust-controller.service || true
      die "restoring $dump failed; the database and package are as they were"
    fi
    echo "database restored from $(basename "$dump")"
  fi

  # conffiles you changed are kept
  DEBIAN_FRONTEND=${DEBIAN_FRONTEND:-noninteractive} apt-get install -y -q --reinstall --allow-downgrades \
    -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$deb" >/dev/null
  # the controller may have hit its restart limit on the newer database
  systemctl reset-failed zentrust-controller.service 2>/dev/null || true
  systemctl start zentrust-controller.service
  for _ in $(seq 20); do
    sleep 1
    systemctl is-active -q zentrust-controller.service || break
  done
  if ! systemctl is-active -q zentrust-controller.service; then
    journalctl -u zentrust-controller.service -n 20 --no-pager >&2 || true
    die "the controller did not stay up on $target (journal above)"
  fi
  echo "zentrust-controller $target is running"
  if [[ -n $kept ]]; then
    echo "The newer database is kept as $kept. Once the appliance works, drop it:"
    echo "  sudo -u postgres dropdb $kept"
  fi
}

die() {
  echo "rollback: $*" >&2
  exit 1
}

psql_admin() { runuser -u postgres -- psql -qX -v ON_ERROR_STOP=1 -d postgres "$@"; }

schema() {
  runuser -u postgres -- psql -qtAX -d "$1" \
    -c 'SELECT coalesce(max(version), 0) FROM _sqlx_migrations WHERE success' 2>/dev/null || echo 0
}

main "$@"
exit
