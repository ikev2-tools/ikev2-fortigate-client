#!/bin/sh
# Debian : après suppression. Recharge systemd ; sur « purge », supprime connexions et groupe.
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload 2>/dev/null || true
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q 2>/dev/null || true
if [ "$1" = purge ]; then
  rm -rf /etc/fortivpnclient
  getent group fortivpn >/dev/null 2>&1 && groupdel fortivpn 2>/dev/null || true
fi
exit 0
