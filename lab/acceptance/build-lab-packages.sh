#!/usr/bin/env bash
# Builds Debian packages for the acceptance lab.
#
#   lab/acceptance/build-lab-packages.sh <out-dir> <release-public-key> [version]
#
# The release public key is a LAB key (zt-release keygen), compiled in so
# the lab can test signed client updates end to end. Packages built this way
# are for the lab only and must never be distributed. With a version, the
# build runs in a temporary git worktree of HEAD with the workspace version
# changed (to make an "upgrade" package); this checkout is not touched.
set -euo pipefail
out=${1:?out dir} key=${2:?lab release public key} version=${3:-}
root=$(cd "$(dirname "$0")/../.." && pwd)
out=$(realpath -m "$out")
src=$root
if [[ -n $version ]]; then
  src=$(mktemp -d)/zentrust
  git -C "$root" worktree add -q --detach "$src" HEAD
  trap 'git -C "$root" worktree remove --force "$src"' EXIT
  sed -i "0,/^version = \".*\"/s//version = \"$version\"/" "$src/Cargo.toml"
  export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$root/target/lab-next}
  ln -s "$root/console/node_modules" "$src/console/node_modules"
fi
cd "$src"
ZT_RELEASE_KEYS=$key cargo build --release --features tpm -p zt-controller -p zt-node -p zt-release
(cd console && npm run build >/dev/null)
packaging/deb/build.sh "$out"
