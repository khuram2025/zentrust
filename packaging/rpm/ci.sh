#!/usr/bin/env bash
# Builds the zentrust-node RPM in AlmaLinux 9 (glibc 2.34: runs on RHEL 9
# and newer, its rebuilds and Fedora), then installs and removes it on fresh
# AlmaLinux 9 and Fedora containers.
# Usage: packaging/rpm/ci.sh [out-dir]   (default dist/). Needs Docker.
# An image may name other registries to fall back to, separated by "|"
# (e.g. "public.ecr.aws/docker/library/almalinux:9|quay.io/almalinuxorg/almalinux:9").
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
out=$(realpath -m "${1:-$root/dist}")
mkdir -p "$out"

# Pulls the first source that answers, trying each in turn and waiting 30,
# then 60 s between rounds, so one registry's rate limit neither fails the
# job nor gets hammered. Prints the image that was pulled.
pull() {
  local srcs src round
  IFS='|' read -ra srcs <<<"$1"
  for round in 1 2 3; do
    for src in "${srcs[@]}"; do
      if docker pull -q "$src" >&2; then
        echo "$src"
        return 0
      fi
      echo "pull of $src failed (round $round)" >&2
    done
    [[ $round -lt 3 ]] && sleep $((round * 30))
  done
  echo "no source for $1 answered" >&2
  return 1
}

build_image=$(pull "${ZT_RPM_BUILD_IMAGE:-almalinux:9}")
echo "== build on $build_image"
docker run --rm -v "$root:/src:ro" -v "$out:/out" "$build_image" \
  bash /src/packaging/rpm/container-build.sh
for spec in ${ZT_RPM_TEST_IMAGES:-almalinux:9 fedora:latest}; do
  image=$(pull "$spec")
  echo "== install test on $image"
  docker run --rm -v "$root:/src:ro" -v "$out:/out:ro" "$image" \
    bash /src/packaging/rpm/container-install-test.sh
done
