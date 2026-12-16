#!/usr/bin/env bash
# Runs the TPM sealing tests against two software TPMs (swtpm).
# Needs: swtpm, libtss2-dev. Usage: lab/tpm-test.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$WORK"; }
trap cleanup EXIT

start_tpm() {
  local name=$1 port=$2
  mkdir -p "$WORK/$name"
  swtpm socket --tpm2 --tpmstate "dir=$WORK/$name" \
    --server "type=tcp,port=$port,bindaddr=127.0.0.1" \
    --ctrl "type=tcp,port=$((port + 1)),bindaddr=127.0.0.1" \
    --flags not-need-init,startup-clear &
  PIDS+=($!)
}

start_tpm laptop 2321
start_tpm other 2331
sleep 1
export ZT_TEST_TPM_TCTI="swtpm:host=127.0.0.1,port=2321"
export ZT_TEST_TPM_TCTI_OTHER="swtpm:host=127.0.0.1,port=2331"
cd "$ROOT"
cargo test -p zt-keystore --features tpm -- --nocapture --test-threads=1
cargo test -p zt-controller --features tpm --test tpm_keys -- --nocapture
