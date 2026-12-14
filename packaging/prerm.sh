#!/bin/sh
# Debian : avant suppression. Arrête et désactive les services.
set -e
if [ "$1" = remove ] || [ "$1" = purge ] || [ "$1" = upgrade ]; then
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now fortivpnd.service 2>/dev/null || true
    systemctl stop 'fortivpn@*.service' 2>/dev/null || true
  fi
fi
exit 0
