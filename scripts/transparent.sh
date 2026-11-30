#!/usr/bin/env bash
# Redirect traffic from LAN clients through Xlocks. Only for a Linux box that is
# ALREADY the clients' gateway (router / Pi). Does nothing for this machine's own traffic.
# IPv4 only: disable IPv6 on that LAN, or IPv6 traffic will skip the filter.
# Usage: sudo scripts/transparent.sh apply|remove <lan-interface>
set -euo pipefail

ACTION="${1:-}"; IFACE="${2:-}"
PROXY_PORT="${XLOCKS_PROXY_PORT:-8080}"
DNS_PORT="${XLOCKS_DNS_PORT:-5300}"
[[ "$ACTION" =~ ^(apply|remove)$ && -n "$IFACE" ]] || { echo "usage: $0 apply|remove <iface>" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
ip link show "$IFACE" >/dev/null

remove() {
  iptables -t nat -D PREROUTING -i "$IFACE" -j XLOCKS 2>/dev/null || true
  iptables -t nat -F XLOCKS 2>/dev/null || true
  iptables -t nat -X XLOCKS 2>/dev/null || true
  iptables -D FORWARD -i "$IFACE" -p udp --dport 443 -j REJECT 2>/dev/null || true
}

remove
if [[ "$ACTION" == apply ]]; then
  sysctl -w net.ipv4.ip_forward=1
  # Redirects stay on if either setting is 1; the slash form copes with names like eth0.10
  sysctl -w net/ipv4/conf/all/send_redirects=0
  sysctl -w "net/ipv4/conf/$IFACE/send_redirects=0"
  iptables -t nat -N XLOCKS
  for proto in udp tcp; do
    iptables -t nat -A XLOCKS -p "$proto" --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
  done
  # Traffic addressed to this box itself (e.g. its SSH or web pages) is left alone.
  iptables -t nat -A XLOCKS -m addrtype --dst-type LOCAL -j RETURN
  for port in 80 443; do
    iptables -t nat -A XLOCKS -p tcp --dport "$port" -j REDIRECT --to-ports "$PROXY_PORT"
  done
  iptables -t nat -A PREROUTING -i "$IFACE" -j XLOCKS
  # Reject QUIC (HTTP/3) so browsers fall back to TCP, which can be inspected.
  iptables -I FORWARD -i "$IFACE" -p udp --dport 443 -j REJECT
  echo "Applied. Set dns_host and proxy_host to this box's LAN address (or 0.0.0.0 behind a firewall)."
  echo "Your existing NAT/routing setup is not modified."
else
  echo "Removed Xlocks rules (IP forwarding left unchanged)."
fi
