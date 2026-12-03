#!/usr/bin/env bash
# Optional macOS Kernel-Level Dummynet (dnctl + pfctl) Stress Harness for Braid-QUIC (S12)
# Usage (requires sudo on macOS):
#   sudo ./scripts/macos_dummynet_stress.sh [bw_mbps] [delay_ms] [plr]
# Example:
#   sudo ./scripts/macos_dummynet_stress.sh 250 100 0.15

set -euo pipefail

BW_MBPS="${1:-250}"
DELAY_MS="${2:-100}"
PLR="${3:-0.15}"
TEST_PORT="${BRAID_DUMMYNET_PORT:-49443}"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "This script targets macOS dnctl/pfctl. On Linux, use: tc qdisc add dev lo root netem delay ${DELAY_MS}ms loss $(awk "BEGIN{print ${PLR}*100}")% rate ${BW_MBPS}mbit"
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run with sudo so dnctl and pfctl can configure loopback dummynet pipes."
  exit 1
fi

cleanup() {
  echo "[cleanup] Flushing pf dummynet anchor and pipes..."
  pfctl -a "braid_stress" -F all >/dev/null 2>&1 || true
  dnctl -q flush >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[setup] Configuring macOS kernel dummynet pipe: ${BW_MBPS}Mbit/s, ${DELAY_MS}ms one-way delay, PLR=${PLR} on UDP port ${TEST_PORT}"
dnctl pipe 1 config bw "${BW_MBPS}Mbit/s" delay "${DELAY_MS}" plr "${PLR}" queue 1000
dnctl pipe 2 config bw "${BW_MBPS}Mbit/s" delay "${DELAY_MS}" plr 0.01 queue 1000

(
  pfctl -sr 2>/dev/null || true
  echo 'dummynet-anchor "braid_stress"'
  echo 'anchor "braid_stress"'
) | pfctl -f - >/dev/null 2>&1 || true

cat <<EOF | pfctl -a "braid_stress" -f -
dummynet out proto udp from 127.0.0.1 to 127.0.0.1 port ${TEST_PORT} pipe 1
dummynet out proto udp from 127.0.0.1 port ${TEST_PORT} to 127.0.0.1 pipe 2
EOF
pfctl -E >/dev/null 2>&1 || true

echo "[run] Running Braid-QUIC real kernel UDP stress test..."
sudo -u "${SUDO_USER:-$USER}" env PATH="/opt/homebrew/bin:/usr/local/go/bin:$PATH" \
  go test -v -run "TestS12_RealKernelUDPSocket_OOB_ECN_And_BraidFEC" .
