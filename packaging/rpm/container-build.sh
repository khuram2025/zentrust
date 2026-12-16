#!/usr/bin/env bash
# Runs inside the AlmaLinux 9 build container started by ci.sh: the source
# is mounted read-only at /src, packages go to /out.
set -euo pipefail
dnf install -y -q dnf-plugins-core >/dev/null
dnf config-manager --set-enabled crb
dnf install -y -q gcc make pkgconf-pkg-config tpm2-tss-devel rpm-build binutils findutils >/dev/null
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal --default-toolchain none
# shellcheck disable=SC1091
. "$HOME/.cargo/env"
export CARGO_TARGET_DIR=/build
cd /src
# the RPM client reports platform linux-<arch>-rpm, so it is offered RPM
# releases only (zt_wire::update::this_platform)
ZT_PACKAGE_FORMAT=rpm cargo build --release --locked --features tpm -p zt-node
/build/release/zt-node version
packaging/rpm/build.sh /out
