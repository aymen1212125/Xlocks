#!/data/data/com.termux/files/usr/bin/sh
# Turn the Xlocks proxy on or off for this Android phone, from Termux with Shizuku's `rish`.
# Usage: xlocks-android.sh on SERVER_IP [PROXY_PORT] | off | status
#
# Setup once: install Shizuku, start it, export rish/rish_shizuku.dex into Termux as
# ~/bin/rish (see Shizuku's "Use Shizuku in terminal apps"), and install xlocks-ca.crt:
# Settings > Security > Encryption & credentials > Install a certificate > CA certificate.
#
# Android cannot set the Wi-Fi DNS server from a script. Set it once by hand:
# Wi-Fi > (your network) > edit > IP settings: Static > DNS 1 = SERVER_IP, DNS 2 empty.
# The proxy alone already filters browsing; DNS adds the blocklist for everything else.
set -eu
STATE="${HOME}/.xlocks-android-state"
run() { rish -c "$1"; }

case "${1:-}" in
  on)
    SERVER="${2:?usage: $0 on SERVER_IP [PROXY_PORT]}"
    PORT="${3:-8080}"
    if [ ! -f "$STATE" ]; then  # remember the original Private DNS mode once
      run "settings get global private_dns_mode" > "$STATE"
    fi
    run "settings put global http_proxy ${SERVER}:${PORT}"
    run "settings put global private_dns_mode off"  # otherwise Private DNS bypasses our DNS
    echo "Proxy set to ${SERVER}:${PORT}; Private DNS off. Restart your browser."
    ;;
  off)
    run "settings put global http_proxy :0"
    if [ -f "$STATE" ]; then
      PREVIOUS="$(tr -d '\r\n' < "$STATE")"
      case "$PREVIOUS" in off|opportunistic|hostname) run "settings put global private_dns_mode $PREVIOUS" ;; esac
      rm -f "$STATE"
    fi
    echo "Proxy cleared and Private DNS mode restored."
    ;;
  status)
    echo "proxy:       $(run 'settings get global http_proxy' | tr -d '\r')"
    echo "private dns: $(run 'settings get global private_dns_mode' | tr -d '\r')"
    ;;
  *)
    echo "usage: $0 on SERVER_IP [PROXY_PORT] | off | status" >&2
    exit 2
    ;;
esac
