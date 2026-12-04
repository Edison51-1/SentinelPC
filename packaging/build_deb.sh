#!/usr/bin/env bash
# Construit SentinelPC_<version>_amd64.deb à partir de dist/SentinelPC (binaire PyInstaller)
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=$(python3 -c "import re;print(re.search(r'\"([\d.]+)\"',open('sentinelpc/__init__.py').read()).group(1))")
PKG="build/deb/sentinelpc_${VERSION}_amd64"
rm -rf "$PKG" && mkdir -p "$PKG/DEBIAN" "$PKG/opt/sentinelpc" "$PKG/usr/bin" \
  "$PKG/usr/share/applications" "$PKG/usr/share/icons/hicolor/256x256/apps"
install -m 755 dist/SentinelPC "$PKG/opt/sentinelpc/SentinelPC"
install -m 644 assets/icon.png "$PKG/usr/share/icons/hicolor/256x256/apps/sentinelpc.png"

cat > "$PKG/usr/bin/sentinelpc" <<'LAUNCH'
#!/bin/sh
# Lance Sentinel PC avec les droits administrateur (pare-feu, ports, DNS, SMART)
if [ "$(id -u)" -ne 0 ]; then
  xhost +SI:localuser:root >/dev/null 2>&1 || true
  ENVV="DISPLAY=${DISPLAY:-:0} XAUTHORITY=${XAUTHORITY:-$HOME/.Xauthority}"
  [ -n "$WAYLAND_DISPLAY" ] && ENVV="$ENVV WAYLAND_DISPLAY=$WAYLAND_DISPLAY XDG_RUNTIME_DIR=$XDG_RUNTIME_DIR"
  if command -v pkexec >/dev/null 2>&1; then
    exec pkexec env $ENVV /opt/sentinelpc/SentinelPC "$@"
  fi
  exec sudo env $ENVV /opt/sentinelpc/SentinelPC "$@"
fi
exec /opt/sentinelpc/SentinelPC "$@"
LAUNCH
chmod 755 "$PKG/usr/bin/sentinelpc"

cat > "$PKG/usr/share/applications/sentinelpc.desktop" <<'DESK'
[Desktop Entry]
Type=Application
Name=Sentinel PC
Comment=Diagnostic du PC, protection réseau et coffre de mots de passe
Exec=sentinelpc
Icon=sentinelpc
Terminal=false
Categories=System;Security;Monitor;
Keywords=diagnostic;sécurité;pare-feu;ports;mots de passe;
DESK

cat > "$PKG/DEBIAN/control" <<CTRL
Package: sentinelpc
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Edison51-1 <noreply@example.com>
Recommends: ufw, smartmontools, policykit-1 | pkexec
Description: Sentinel PC - diagnostic et protection du PC
 Diagnostic complet des composants (durée de vie des disques, batterie,
 températures), analyse et fermeture des ports, protection automatique à la
 connexion à Internet, coffre de mots de passe chiffré, nettoyage et performance.
CTRL

cat > "$PKG/DEBIAN/postinst" <<'POST'
#!/bin/sh
set -e
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true
exit 0
POST
chmod 755 "$PKG/DEBIAN/postinst"

mkdir -p dist
dpkg-deb --build --root-owner-group "$PKG" "dist/SentinelPC_${VERSION}_amd64.deb"
echo "Créé : dist/SentinelPC_${VERSION}_amd64.deb"
