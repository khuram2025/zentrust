#!/usr/bin/env bash
# Builds the zentrust-node RPM in AlmaLinux 9 (glibc 2.34: runs on RHEL 9
# and newer, its rebuilds and Fedora), then installs and removes it on fresh
# AlmaLinux 9 and Fedora containers.
# Usage: packaging/rpm/ci.sh [out-dir]   (default dist/). Needs Docker.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
out=$(realpath -m "${1:-$root/dist}")
mkdir -p "$out"
build_image=${ZT_RPM_BUILD_IMAGE:-almalinux:9}
docker run --rm -v "$root:/src:ro" -v "$out:/out" "$build_image" \
  bash /src/packaging/rpm/container-build.sh
for image in ${ZT_RPM_TEST_IMAGES:-almalinux:9 fedora:latest}; do
  echo "== install test on $image"
  docker run --rm -v "$root:/src:ro" -v "$out:/out:ro" "$image" \
    bash /src/packaging/rpm/container-install-test.sh
done
