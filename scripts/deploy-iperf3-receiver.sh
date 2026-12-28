#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# ==============================================================================
# SLA PUNK — Remote Private / Cloud VPS iPerf3 Receiver Deployment Script
# Deploys a dedicated, locked-down iPerf3 receiver via Docker or systemd
# for private MAN circuits or dedicated Internet bandwidth SLA verification.
# ==============================================================================
set -euo pipefail

PORT="${IPERF3_PORT:-5201}"
BIND_IP="${IPERF3_BIND_IP:-0.0.0.0}"
MODE="${IPERF3_DEPLOY_MODE:-docker}" # docker | systemd
ALLOW_CIDR="${IPERF3_ALLOW_CIDR:-}"

usage() {
  cat <<EOF
Usage: $0 [--port 5201] [--bind 0.0.0.0] [--mode docker|systemd] [--allow-cidr X.X.X.X/32]

Deploys an iPerf3 receiver endpoint for SLA PUNK scheduled bandwidth/jitter tests.
Official iPerf3 documentation: https://iperf.fr/
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --bind) BIND_IP="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --allow-cidr) ALLOW_CIDR="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

echo "[SLA PUNK] Deploying iPerf3 receiver on ${BIND_IP}:${PORT} (mode=${MODE})..."

if [[ "${MODE}" == "docker" ]]; then
  docker rm -f sla-punk-iperf3-receiver >/dev/null 2>&1 || true
  docker run -d \
    --name sla-punk-iperf3-receiver \
    --restart unless-stopped \
    -p "${BIND_IP}:${PORT}:${PORT}/tcp" \
    -p "${BIND_IP}:${PORT}:${PORT}/udp" \
    networkstatic/iperf3 -s -p "${PORT}"
  echo "[OK] Docker container 'sla-punk-iperf3-receiver' listening on ${BIND_IP}:${PORT} (TCP/UDP)."
elif [[ "${MODE}" == "systemd" ]]; then
  if ! command -v iperf3 >/dev/null 2>&1; then
    echo "Error: 'iperf3' binary not found. Install via apt/dnf first." >&2
    exit 1
  fi
  cat >/etc/systemd/system/sla-punk-iperf3.service <<EOF
[Unit]
Description=SLA PUNK iPerf3 SLA Verification Receiver
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
ExecStart=$(command -v iperf3) -s -B ${BIND_IP} -p ${PORT}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now sla-punk-iperf3.service
  echo "[OK] systemd service 'sla-punk-iperf3.service' active on ${BIND_IP}:${PORT}."
else
  echo "Invalid mode: ${MODE} (expected 'docker' or 'systemd')" >&2
  exit 1
fi

if [[ -n "${ALLOW_CIDR}" ]]; then
  echo "[SECURITY HINT] Restrict access strictly to your SLA PUNK probe IP (${ALLOW_CIDR}):"
  echo "  ufw allow from ${ALLOW_CIDR} to any port ${PORT} proto tcp"
  echo "  ufw allow from ${ALLOW_CIDR} to any port ${PORT} proto udp"
fi
