#!/bin/sh
# Builds the macOS installer package for the ZenTrust client.
#
#   packaging/macos/build-pkg.sh <zt-node binary> <version> <out.pkg>
#
# Run on macOS (pkgbuild is part of the Xcode command line tools). For a
# universal binary, build both architectures and join them with lipo first.
# Release builds are signed and notarised with the company's Apple
# Developer ID: set ZT_DEVELOPER_ID_INSTALLER to the "Developer ID
# Installer: ..." identity and the package is signed with productsign; the
# notarisation step (xcrun notarytool) runs in the release pipeline.
set -eu
bin=$1 version=$2 out=$3
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
install -d "$work/root/usr/local/bin" "$work/root/Library/LaunchDaemons"
install -m 0755 "$bin" "$work/root/usr/local/bin/zt-node"
install -m 0644 "$here/com.zentrust.node.plist" "$work/root/Library/LaunchDaemons/"
plutil -lint "$work/root/Library/LaunchDaemons/com.zentrust.node.plist"
chmod 0755 "$here/scripts/preinstall" "$here/scripts/postinstall"
pkgbuild --root "$work/root" --scripts "$here/scripts" \
  --identifier com.zentrust.node --version "$version" \
  --install-location / "$work/unsigned.pkg"
if [ -n "${ZT_DEVELOPER_ID_INSTALLER:-}" ]; then
  productsign --sign "$ZT_DEVELOPER_ID_INSTALLER" "$work/unsigned.pkg" "$out"
else
  echo "warning: ZT_DEVELOPER_ID_INSTALLER not set; the package is unsigned" >&2
  cp "$work/unsigned.pkg" "$out"
fi
pkgutil --payload-files "$out" | grep -q zt-node
echo "built $out"
