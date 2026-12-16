#!/usr/bin/env bash
# Builds the zentrust-node RPM from a release binary.
# Usage: packaging/rpm/build.sh [out-dir]   (default dist/)
# Needs: rpmbuild, and target/release/zt-node built with
#   ZT_PACKAGE_FORMAT=rpm cargo build --release --features tpm -p zt-node
# on the oldest distribution the package should run on (CI uses AlmaLinux
# 9, glibc 2.34), so the client updates itself with RPM releases.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
out=$(realpath -m "${1:-$root/dist}")
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
bin="${CARGO_TARGET_DIR:-$root/target}/release"
[[ -x $bin/zt-node ]] || { echo "missing $bin/zt-node: ZT_PACKAGE_FORMAT=rpm cargo build --release --features tpm -p zt-node" >&2; exit 1; }
"$bin/zt-node" --version | grep -q "$version" || { echo "$bin/zt-node is not version $version" >&2; exit 1; }
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
staged="$work/bin"
mkdir -p "$staged"
install -m 0755 "$bin/zt-node" "$staged/zt-node"
strip --strip-unneeded --remove-section=.comment --remove-section=.note "$staged/zt-node"
rpmbuild -bb --quiet \
  --define "_topdir $work/rpmbuild" \
  --define "zt_version $version" \
  --define "zt_root $root" \
  --define "zt_bin $staged" \
  "$root/packaging/rpm/zentrust-node.spec"
for f in "$work"/rpmbuild/RPMS/*/*.rpm; do
  cp "$f" "$out/"
  echo "$out/$(basename "$f")"
done
