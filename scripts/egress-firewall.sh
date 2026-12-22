#!/usr/bin/env bash
# Optional Linux / Docker host-level default-deny egress firewall for the IshAstra scanner UID.
# Requires CAP_NET_ADMIN / root on the container or host (not executable inside unprivileged sandboxes).
#
# Usage:
#   sudo ISHASTRA_UID=1000 ISHASTRA_PROXY_PORT=8899 ./scripts/egress-firewall.sh apply
#   sudo ISHASTRA_UID=1000 ./scripts/egress-firewall.sh reset
set -euo pipefail

CMD="${1:-help}"
SCANNER_UID="${ISHASTRA_UID:-1000}"
PROXY_PORT="${ISHASTRA_PROXY_PORT:-8899}"
CHAIN="ISHASTRA_EGRESS"

case "$CMD" in
  apply)
    iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"
    iptables -D OUTPUT -m owner --uid-owner "$SCANNER_UID" -j "$CHAIN" 2>/dev/null || true
    # Allow established/related return traffic and loopback proxy connections only
    iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    iptables -A "$CHAIN" -o lo -p tcp --dport "$PROXY_PORT" -j ACCEPT
    # Drop direct DNS/UDP and raw IP egress from untrusted scanner UID so traffic must traverse the proxy
    iptables -A "$CHAIN" -j REJECT --reject-with icmp-admin-prohibited
    iptables -I OUTPUT 1 -m owner --uid-owner "$SCANNER_UID" -j "$CHAIN"
    echo "[IshAstra] Applied OS-level default-deny egress policy for UID $SCANNER_UID (proxy port $PROXY_PORT)."
    ;;
  reset)
    iptables -D OUTPUT -m owner --uid-owner "$SCANNER_UID" -j "$CHAIN" 2>/dev/null || true
    iptables -F "$CHAIN" 2>/dev/null || true
    iptables -X "$CHAIN" 2>/dev/null || true
    echo "[IshAstra] Removed $CHAIN egress rules for UID $SCANNER_UID."
    ;;
  *)
    echo "Usage: $0 {apply|reset}"
    exit 1
    ;;
esac
