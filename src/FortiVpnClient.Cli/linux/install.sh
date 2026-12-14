#!/bin/sh
# Installation de FortiVpnClient pour Linux (à lancer depuis le dossier décompressé) :
#   sudo sh install.sh               installe ou met à jour (application graphique + commande fortivpn)
#   sudo sh install.sh --uninstall   désinstalle (les connexions enregistrées sont gardées)
#   sudo sh install.sh --purge       désinstalle ET supprime les connexions et leurs secrets
set -eu

DEST=/opt/fortivpnclient
UNIT=/etc/systemd/system/fortivpn@.service
DAEMON_UNIT=/etc/systemd/system/fortivpnd.service
LINK=/usr/local/bin/fortivpn
VAULT=/etc/fortivpnclient
GROUP=fortivpn
DESKTOP=/usr/share/applications/fortivpnclient.desktop
AUTOSTART=/etc/xdg/autostart/fortivpnclient.desktop
ICON=/usr/share/icons/hicolor/256x256/apps/fortivpnclient.png

if [ "$(id -u)" -ne 0 ]; then
    echo "Lance l'installation avec sudo : sudo sh install.sh" >&2
    exit 1
fi

SRC=$(cd "$(dirname "$0")" && pwd)
HAS_SYSTEMD=0
command -v systemctl >/dev/null 2>&1 && HAS_SYSTEMD=1

stop_all() {
    if [ "$HAS_SYSTEMD" -eq 1 ]; then
        systemctl stop fortivpnd.service 2>/dev/null || true
        systemctl stop 'fortivpn@*.service' 2>/dev/null || true
    fi
}

case "${1:-}" in
    --uninstall|--purge)
        stop_all
        if [ "$HAS_SYSTEMD" -eq 1 ]; then
            systemctl disable fortivpnd.service 2>/dev/null || true
            for u in $(systemctl list-unit-files 'fortivpn@*.service' --no-legend 2>/dev/null | awk '{print $1}'); do
                systemctl disable "$u" 2>/dev/null || true
            done
        fi
        rm -f "$UNIT" "$DAEMON_UNIT" "$LINK" "$DESKTOP" "$AUTOSTART" "$ICON"
        rm -rf "$DEST"
        [ "$HAS_SYSTEMD" -eq 1 ] && systemctl daemon-reload || true
        command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
        if [ "${1}" = "--purge" ]; then
            rm -rf "$VAULT"
            getent group "$GROUP" >/dev/null 2>&1 && groupdel "$GROUP" 2>/dev/null || true
            echo "Désinstallé, connexions et secrets supprimés."
        else
            echo "Désinstallé. Connexions gardées dans $VAULT (sudo sh install.sh --purge pour les supprimer)."
        fi
        exit 0
        ;;
    "") ;;
    *)
        echo "Option inconnue : $1" >&2
        exit 1
        ;;
esac

# Vérifications
[ -f "$SRC/fortivpn" ] || { echo "fortivpn introuvable dans $SRC" >&2; exit 1; }
if [ ! -c /dev/net/tun ]; then
    echo "Attention : /dev/net/tun absent (module « tun » du noyau). Essaie : sudo modprobe tun" >&2
fi
if ! command -v ip >/dev/null 2>&1; then
    echo "Attention : commande « ip » absente : installe le paquet iproute2." >&2
fi

stop_all

# Programme et bibliothèques dans /opt (root, lecture seule pour les autres)
install -d -m 0755 "$DEST"
for f in "$SRC"/*; do
    name=$(basename "$f")
    case "$name" in
        install.sh|*.service|*.desktop) continue ;;
    esac
    install -m 0644 "$f" "$DEST/$name"
done
chmod 0755 "$DEST/fortivpn"
[ -f "$DEST/fortivpn-gui" ] && chmod 0755 "$DEST/fortivpn-gui"
chown -R root:root "$DEST"
ln -sf "$DEST/fortivpn" "$LINK"

# Coffre des connexions : root uniquement
install -d -m 0700 -o root -g root "$VAULT"

# Groupe « fortivpn » : ses membres peuvent piloter le VPN depuis l'application (sans être root).
# L'utilisateur qui installe y est ajouté.
getent group "$GROUP" >/dev/null 2>&1 || groupadd --system "$GROUP"
ADDED=""
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    if ! id -nG "$SUDO_USER" | tr ' ' '\n' | grep -qx "$GROUP"; then
        usermod -aG "$GROUP" "$SUDO_USER"
        ADDED="$SUDO_USER"
    fi
fi

# Services systemd : fortivpnd (pour l'application) et fortivpn@<nom> (connexion permanente sans application)
if [ "$HAS_SYSTEMD" -eq 1 ]; then
    install -m 0644 "$SRC/fortivpn@.service" "$UNIT"
    install -m 0644 "$SRC/fortivpnd.service" "$DAEMON_UNIT"
    systemctl daemon-reload
    systemctl enable --now fortivpnd.service
fi

# Menu des applications, icône, et icône près de l'horloge à l'ouverture de session
if [ -f "$DEST/fortivpn-gui" ]; then
    install -D -m 0644 "$SRC/fortivpnclient.desktop" "$DESKTOP"
    install -D -m 0644 "$SRC/fortivpnclient-autostart.desktop" "$AUTOSTART"
    [ -f "$SRC/fortivpnclient.png" ] && install -D -m 0644 "$SRC/fortivpnclient.png" "$ICON"
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
    command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true
fi

echo "Installé dans $DEST."
echo "  Application :            menu des applications > FortiVpnClient"
echo "  En ligne de commande :   sudo fortivpn help"
if [ -n "$ADDED" ]; then
    echo ""
    echo "  IMPORTANT : $ADDED a été ajouté au groupe « $GROUP »."
    echo "  Ferme ta session puis rouvre-la (ou redémarre) avant d'ouvrir l'application."
fi
