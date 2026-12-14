#!/bin/sh
# Debian : après installation. Crée le groupe « fortivpn », ajoute l'utilisateur, démarre le service.
set -e
case "$1" in
  configure)
    getent group fortivpn >/dev/null 2>&1 || groupadd --system fortivpn
    # L'utilisateur qui a lancé « sudo apt install » peut piloter le VPN sans être root
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
      usermod -aG fortivpn "$SUDO_USER" 2>/dev/null || true
    fi
    # Les binaires .NET doivent être exécutables
    chmod 0755 /opt/fortivpnclient/fortivpn /opt/fortivpnclient/fortivpn-gui 2>/dev/null || true
    chmod 0700 /etc/fortivpnclient 2>/dev/null || true
    if command -v systemctl >/dev/null 2>&1; then
      systemctl daemon-reload || true
      systemctl enable --now fortivpnd.service || true
    fi
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q || true
    command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true
    echo ""
    echo "FortiVpnClient installé. Ouvre-le depuis le menu des applications."
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
      echo "IMPORTANT : ferme ta session et rouvre-la (ajout au groupe « fortivpn »)."
    fi
    ;;
esac
exit 0
