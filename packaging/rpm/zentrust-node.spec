# ZenTrust mesh client for RPM-based distributions (RHEL 9 and newer, and
# their rebuilds, Fedora). Built from a prebuilt release binary by
# packaging/rpm/build.sh; see that script for the defines it passes.
%global debug_package %{nil}
%global _build_id_links none
%{!?_unitdir:%global _unitdir /usr/lib/systemd/system}

Name:           zentrust-node
Version:        %{zt_version}
Release:        1
Summary:        ZenTrust mesh client
License:        LicenseRef-ZenTrust-Proprietary
URL:            https://zentrust.invalid/
Requires:       iproute
Requires:       nftables
Requires:       systemd
Requires(pre):  shadow-utils

%description
Joins this machine to a ZenTrust mesh: direct WireGuard tunnels to the
peers that policy allows, private DNS, health checks, gateway mode, LAN
lockdown and a kill switch.

%install
install -D -m 0755 %{zt_bin}/zt-node %{buildroot}%{_bindir}/zt-node
for u in zentrust-node.service zentrust-update.path zentrust-update.service zentrust-killswitch.service; do
  install -D -m 0644 %{zt_root}/appliance/systemd/$u %{buildroot}%{_unitdir}/$u
done
install -D -m 0644 %{zt_root}/appliance/node.env %{buildroot}%{_sysconfdir}/zentrust/node.env
install -D -m 0644 %{zt_root}/README.md %{buildroot}%{_docdir}/%{name}/README.md
install -D -m 0644 %{zt_root}/docs/operations/linux-client.md %{buildroot}%{_docdir}/%{name}/linux-client.md

%pre
# members may run `zt-node status` without root
getent group zentrust-users >/dev/null || groupadd -r zentrust-users
exit 0

%post
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || :
  systemctl enable --now zentrust-update.path >/dev/null 2>&1 || :
  # restores a kill switch at boot, if a client started with --kill-switch
  systemctl enable zentrust-killswitch.service >/dev/null 2>&1 || :
  # starts once the device is enrolled: zt-node enrol ..., then
  # systemctl enable --now zentrust-node
  if [ "$1" -ge 2 ] && systemctl is-active -q zentrust-node.service; then
    systemctl restart zentrust-node.service || :
  fi
fi

%preun
if [ "$1" -eq 0 ]; then
  if [ -d /run/systemd/system ]; then
    systemctl disable --now zentrust-node.service zentrust-update.path >/dev/null 2>&1 || :
    systemctl disable zentrust-killswitch.service >/dev/null 2>&1 || :
  fi
  # an uninstalled client must not leave the network closed
  %{_bindir}/zt-node --state-dir /var/lib/zentrust-node lockdown off >/dev/null 2>&1 || :
fi

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload || :; fi

%files
%{_bindir}/zt-node
%{_unitdir}/zentrust-node.service
%{_unitdir}/zentrust-update.path
%{_unitdir}/zentrust-update.service
%{_unitdir}/zentrust-killswitch.service
%dir %{_sysconfdir}/zentrust
%config(noreplace) %{_sysconfdir}/zentrust/node.env
%doc %{_docdir}/%{name}/README.md
%doc %{_docdir}/%{name}/linux-client.md
