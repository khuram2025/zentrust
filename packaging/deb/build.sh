#!/usr/bin/env bash
# Builds the Debian packages:
#   zentrust-controller  controller, console, systemd unit, AppArmor profile
#   zentrust-node        client, systemd unit, AppArmor profile
# Usage: packaging/deb/build.sh [out-dir]   (default dist/)
# Needs: release binaries built with the tpm feature, the built console,
# dpkg-dev. Run from any directory.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
out=$(realpath -m "${1:-$root/dist}")
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
arch=$(dpkg --print-architecture)
if [[ -n ${ZT_DEB_REVISION:-} ]]; then
  [[ $ZT_DEB_REVISION =~ ^[a-z0-9.]+$ ]] || exit 2
  version="$version-$ZT_DEB_REVISION"
fi
bin="${CARGO_TARGET_DIR:-$root/target}/release"
for b in zt-controller zt-node; do
  [[ -x $bin/$b ]] || { echo "missing $bin/$b: cargo build --release --features tpm -p zt-controller -p zt-node" >&2; exit 1; }
done
[[ -f $root/console/dist/index.html ]] || { echo "missing console/dist: (cd console && npm ci && npm run build)" >&2; exit 1; }
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Shared-library dependencies as "package (>= version)", from the libraries
# the binary links directly (DT_NEEDED).
shlib_deps() {
  local f=$1 soname path pkg ver seen=()
  for soname in $(objdump -p "$f" | awk '/NEEDED/{print $2}'); do
    path=$(ldconfig -p | awk -v s="$soname" '$1 == s && /x86-64|AArch64|aarch64/ {print $NF; exit}')
    [[ -n $path ]] || path=$(ldconfig -p | awk -v s="$soname" '$1 == s {print $NF; exit}')
    [[ -n $path ]] || { echo "cannot find $soname" >&2; exit 1; }
    pkg=$(dpkg -S "$(realpath "$path")" 2>/dev/null | head -1 | cut -d: -f1 || true)
    if [[ -z $pkg ]]; then
      pkg=$(dpkg -S "$path" 2>/dev/null | head -1 | cut -d: -f1 || true)
    fi
    [[ -n $pkg ]] || { echo "no package owns $path" >&2; exit 1; }
    [[ " ${seen[*]-} " == *" $pkg "* ]] && continue
    seen+=("$pkg")
    ver=$(dpkg-query -W -f='${Version}' "$pkg" | sed 's/-[^-]*$//')
    printf '%s (>= %s), ' "$pkg" "$ver"
  done
}

package() {
  local name=$1 desc=$2 deps=$3 dir="$work/$1"
  mkdir -p "$dir/DEBIAN" "$dir/usr/share/doc/$name"
  find "$dir/usr/bin" -type f -exec strip --strip-unneeded --remove-section=.comment --remove-section=.note {} +
  cat >"$dir/usr/share/doc/$name/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: ZenTrust

Files: *
Copyright: $(date -u +%Y) ZenTrust
License: proprietary
 All rights reserved. Use is subject to the licence agreement.
EOF
  printf '%s (%s) unstable; urgency=medium\n\n  * Release %s.\n\n -- ZenTrust <security@zentrust.invalid>  %s\n' \
    "$name" "$version" "$version" "$(date -uR)" | gzip -9n >"$dir/usr/share/doc/$name/changelog.gz"
  chmod 0644 "$dir/usr/share/doc/$name/copyright" "$dir/usr/share/doc/$name/changelog.gz"
  cat >"$dir/DEBIAN/control" <<EOF
Package: $name
Version: $version
Architecture: $arch
Maintainer: ZenTrust <security@zentrust.invalid>
Section: net
Priority: optional
Depends: ${deps%, }
Description: $desc
EOF
  (cd "$dir" && find . -type f ! -path './DEBIAN/*' -printf '%P\0' | xargs -0 md5sum >DEBIAN/md5sums)
  dpkg-deb --root-owner-group -Zxz --build "$dir" "$out/${name}_${version}_${arch}.deb" >/dev/null
  echo "$out/${name}_${version}_${arch}.deb"
}

# ---- controller -------------------------------------------------------------
c="$work/zentrust-controller"
install -D -m 0755 "$bin/zt-controller" "$c/usr/bin/zt-controller"
install -D -m 0755 "$bin/zt-node" "$c/usr/lib/zentrust/gateway-node"
strip --strip-unneeded --remove-section=.comment --remove-section=.note "$c/usr/lib/zentrust/gateway-node"
rustc --edition 2024 -O "$root/appliance/managed/zt.rs" -o "$c/usr/bin/zt"
for unit in service timer; do
  install -D -m 0644 "$root/appliance/managed/zentrust-health.$unit" "$c/usr/lib/systemd/system/zentrust-health.$unit"
done
for unit in zt-routing.service zt-routing-refresh.timer zt-maintenance.socket zt-maintenance@.service zt-gateway.service zt-lease@.service zt-interfaces.timer zt-interfaces.service; do
  install -D -m 0644 "$root/appliance/managed/$unit" "$c/usr/lib/systemd/system/$unit"
done
mkdir -p "$c/usr/lib/systemd/system/zt-directory.service.d"
printf '[Service]\nRuntimeDirectory=zt-directory-public\nRuntimeDirectoryMode=0755\nRuntimeDirectoryPreserve=yes\n' >"$c/usr/lib/systemd/system/zt-directory.service.d/gateways.conf"
mkdir -p "$c/usr/share/zentrust"
cp -r "$root/console/dist" "$c/usr/share/zentrust/console"
find "$c/usr/share/zentrust/console" -type d -exec chmod 0755 {} + -o -type f -exec chmod 0644 {} +
install -D -m 0644 "$root/appliance/systemd/zentrust-controller.service" "$c/usr/lib/systemd/system/zentrust-controller.service"
install -D -m 0644 "$root/appliance/systemd/zentrust-backup.service" "$c/usr/lib/systemd/system/zentrust-backup.service"
install -D -m 0644 "$root/appliance/systemd/zentrust-backup.timer" "$c/usr/lib/systemd/system/zentrust-backup.timer"
install -D -m 0644 "$root/appliance/apparmor/usr.bin.zt-controller" "$c/etc/apparmor.d/usr.bin.zt-controller"
install -D -m 0644 "$root/appliance/controller.env" "$c/usr/share/zentrust/controller.env.example"
install -D -m 0644 "$root/README.md" "$c/usr/share/doc/zentrust-controller/README.md"
cp -r "$root/appliance" "$c/usr/share/zentrust/appliance"
for file in connector.py h2link.py connector.service check_feed.py zt-feed-check.service zt-feed-check.timer; do
  install -m 0644 "$root/services/registration/$file" "$c/usr/share/zentrust/appliance/managed/$file"
done
for file in connector.service zt-feed-check.service zt-feed-check.timer; do
  dest=$file
  if [ "$file" = connector.service ]; then dest=zt-connector.service; fi
  sed 's|/usr/local/lib/zentrust-edge/|/usr/share/zentrust/appliance/managed/|g' "$root/services/registration/$file" >"$c/usr/lib/systemd/system/$dest"
done
sed -i '/^DynamicUser=yes/a RuntimeDirectory=zt-outbound' "$c/usr/lib/systemd/system/zt-connector.service"
find "$c/usr/share/zentrust/appliance" -type f -exec chmod 0644 {} +
chmod 0755 "$c/usr/share/zentrust/appliance/managed/lease.py"
chmod 0755 "$c/usr/share/zentrust/appliance/install.sh" "$c/usr/share/zentrust/appliance/nftables/zentrust-appliance.nft" \
  "$c/usr/share/zentrust/appliance/backup.sh" "$c/usr/share/zentrust/appliance/check.sh" "$c/usr/share/zentrust/appliance/rollback.sh" "$c/usr/share/zentrust/appliance/standby/"*.sh
mkdir -p "$c/DEBIAN"
echo "/etc/apparmor.d/usr.bin.zt-controller" >"$c/DEBIAN/conffiles"
# keeps a dump of the database before an upgrade, for appliance/rollback.sh
install -m 0755 "$root/packaging/deb/controller.preinst" "$c/DEBIAN/preinst"
cat >"$c/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  getent group zentrust >/dev/null || addgroup --system zentrust
  getent passwd zentrust >/dev/null || adduser --system --ingroup zentrust \
    --home /var/lib/zentrust --no-create-home --shell /usr/sbin/nologin zentrust
  getent group tss >/dev/null && adduser zentrust tss >/dev/null || true
  install -d -m 0750 -o root -g zentrust /etc/zentrust
  # signed client releases for zt-controller add-update (the AppArmor
  # profile lets the controller read release files only from here)
  install -d -m 0755 -o root -g root /var/lib/zentrust-releases
  # /etc/zentrust/controller.env is written by appliance/install.sh with this
  # appliance's name and addresses; until then the service does not start.
  if command -v apparmor_parser >/dev/null && [ -d /sys/kernel/security/apparmor ]; then
    apparmor_parser -r -W /etc/apparmor.d/usr.bin.zt-controller || true
  fi
  # Appliances installed before 0.0.3: devices may also use 443, redirected
  # to the device listener (appliance/nftables/zentrust-appliance.nft). Only
  # the ZenTrust appliance firewall is changed, only by adding that table,
  # and only if the result passes `nft -c`.
  if [ -f /etc/nftables.conf ] && command -v nft >/dev/null \
     && grep -q '^table inet zentrust_host' /etc/nftables.conf \
     && ! grep -q 'zentrust_devices_443' /etc/nftables.conf; then
    t=$(mktemp)
    cat /etc/nftables.conf >"$t"
    cat >>"$t" <<'NFT'

# Devices on networks that allow only HTTPS reach the device listener
# (8443) on 443 too: enrolment, the control channel and the relay over TLS.
table inet zentrust_devices_443 {
  chain prerouting {
    type nat hook prerouting priority dstnat; policy accept;
    tcp dport 443 redirect to :8443
  }
}
NFT
    if nft -c -f "$t"; then
      cat "$t" >/etc/nftables.conf
      nft -f /etc/nftables.conf || true
    fi
    rm -f "$t"
  fi
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable zentrust-controller.service >/dev/null
    systemctl enable --now zentrust-health.timer >/dev/null
    if [ -f /etc/zentrust/directory-enabled ]; then
      systemctl enable --now zt-interfaces.timer >/dev/null
      systemctl enable zt-gateway.service >/dev/null
      if [ -f /var/lib/zt-maintenance/gateway.json ]; then
        systemctl try-restart zt-gateway.service
      fi
    fi
    if [ -f /etc/zentrust/routing.json ] && [ -x /usr/sbin/bird ]; then
      systemctl enable zt-routing.service zt-routing-refresh.timer >/dev/null
    fi
    if [ -f /etc/zentrust/connector.json ] || [ -f /etc/zentrust/directory-enabled ]; then
      systemctl enable --now zt-maintenance.socket >/dev/null
    fi
    # restart on upgrade; a fresh install starts once configured (install.sh)
    if systemctl is-active -q zentrust-controller.service; then
      systemctl restart zentrust-controller.service
    fi
  fi
fi
EOF
cat >"$c/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ] && [ "$1" = remove ]; then
  systemctl disable --now zentrust-controller.service >/dev/null || true
  systemctl disable --now zt-routing-refresh.timer zt-routing.service >/dev/null || true
  systemctl disable --now zt-maintenance.socket >/dev/null || true
  systemctl disable --now zt-interfaces.timer zt-gateway.service >/dev/null || true
  systemctl disable --now zentrust-health.timer >/dev/null || true
fi
EOF
cat >"$c/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = purge ]; then
  # keys and certificates are kept on purge: they are the controller's identity
  rm -f /etc/zentrust/controller.env
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi
EOF
chmod 0755 "$c/DEBIAN/postinst" "$c/DEBIAN/prerm" "$c/DEBIAN/postrm"
package zentrust-controller \
  "ZenTrust controller appliance service
 On-premises controller for the ZenTrust zero trust mesh: enrolment,
 identity, policy, signed network maps, relay and the admin console." \
  "$(shlib_deps "$bin/zt-controller")adduser, systemd, python3 (>= 3.11), openssl, iproute2, busybox-static"
# a package that installed appliances could not start is not built at all
if ! python3 "$root/packaging/deb/check-migrations.py" "$out/zentrust-controller_${version}_${arch}.deb"; then
  rm -f "$out/zentrust-controller_${version}_${arch}.deb"
  exit 1
fi

# ---- node -------------------------------------------------------------------
n="$work/zentrust-node"
install -D -m 0755 "$bin/zt-node" "$n/usr/bin/zt-node"
install -D -m 0644 "$root/appliance/systemd/zentrust-node.service" "$n/usr/lib/systemd/system/zentrust-node.service"
install -D -m 0644 "$root/appliance/systemd/zentrust-update.path" "$n/usr/lib/systemd/system/zentrust-update.path"
install -D -m 0644 "$root/appliance/systemd/zentrust-update.service" "$n/usr/lib/systemd/system/zentrust-update.service"
install -D -m 0644 "$root/appliance/systemd/zentrust-killswitch.service" "$n/usr/lib/systemd/system/zentrust-killswitch.service"
install -D -m 0644 "$root/appliance/apparmor/usr.bin.zt-node" "$n/etc/apparmor.d/usr.bin.zt-node"
install -D -m 0644 "$root/appliance/node.env" "$n/etc/zentrust/node.env"
install -D -m 0644 "$root/README.md" "$n/usr/share/doc/zentrust-node/README.md"
mkdir -p "$n/DEBIAN"
printf '%s\n' /etc/apparmor.d/usr.bin.zt-node /etc/zentrust/node.env >"$n/DEBIAN/conffiles"
cat >"$n/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  # members may run `zt-node status` without root
  getent group zentrust-users >/dev/null || addgroup --system zentrust-users
  if command -v apparmor_parser >/dev/null && [ -d /sys/kernel/security/apparmor ]; then
    apparmor_parser -r -W /etc/apparmor.d/usr.bin.zt-node || true
  fi
  if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
    systemctl enable --now zentrust-update.path >/dev/null || true
    # restores a kill switch at boot, if a client started with --kill-switch
    systemctl enable zentrust-killswitch.service >/dev/null || true
    # starts once the device is enrolled: zt-node enrol ..., then
    # systemctl enable --now zentrust-node
    if systemctl is-active -q zentrust-node.service; then
      systemctl restart zentrust-node.service
    fi
  fi
fi
EOF
cat >"$n/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ -d /run/systemd/system ] && [ "$1" = remove ]; then
  systemctl disable --now zentrust-node.service >/dev/null || true
  systemctl disable --now zentrust-update.path >/dev/null || true
  systemctl disable zentrust-killswitch.service >/dev/null || true
fi
if [ "$1" = remove ]; then
  # an uninstalled client must not leave the network closed
  /usr/bin/zt-node --state-dir /var/lib/zentrust-node lockdown off >/dev/null 2>&1 || true
fi
EOF
chmod 0755 "$n/DEBIAN/postinst" "$n/DEBIAN/prerm"
package zentrust-node \
  "ZenTrust mesh client
 Joins this machine to a ZenTrust mesh: direct WireGuard tunnels to the
 peers that policy allows, private DNS, health checks and gateway mode." \
  "$(shlib_deps "$bin/zt-node")adduser, iproute2, nftables"
