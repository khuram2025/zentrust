#!/usr/bin/env bash
# Reviewed Ubuntu Server cloud image reduction. Abort if APT would remove
# anything outside the list, including an unexpected metapackage.
set -euo pipefail
[[ $EUID == 0 ]] && grep -qx 'VERSION_ID="26.04"' /etc/os-release || exit 1
packages=(snapd modemmanager udisks2 git git-man ssh-import-id)
allowed='^(exfatprogs|ubuntu-server|git|git-man|udisks2|libblockdev-(smart|crypto|fs|loop|mdraid|nvme|part|swap|utils)3|libblockdev3|libatasmart4|libbytesize1|libbytesize-common|liberror-perl|libvolume-key1|libgpgme45|modemmanager|libqmi-utils|libgudev-1.0-0|libmbim-utils|libnss3|libnspr4|libnvme1t64|usb-modeswitch|tcl|tcl8.6|libtcl8.6|libudisks2-0|snapd|ssh-import-id|usb-modeswitch-data)$'
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
plan=$(apt-get -s purge --auto-remove "${packages[@]}")
while read -r name; do
  [[ -z $name || $name =~ $allowed ]] || { echo "Review removal of $name" >&2; exit 1; }
done < <(awk '/^(Purg|Remv) /{print $2}' <<<"$plan")
if [[ ${1:-} == --apply ]]; then
  apt-get -y purge --auto-remove "${packages[@]}"
else
  echo "$plan"
fi
