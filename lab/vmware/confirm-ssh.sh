#!/usr/bin/env bash
# Run from a NEW SSH connection after install-lab.sh. That this runs at all
# proves new connections work under the appliance's SSH and firewall
# settings, so the 10-minute safety net can stand down. No privilege needed.
set -euo pipefail
lab=$(cd "$(dirname "$0")" && pwd)
date -u +%FT%TZ >"$lab/ssh-confirmed"
echo "SSH access confirmed from a new connection; the access settings stay."
