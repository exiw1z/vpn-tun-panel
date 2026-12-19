#!/usr/bin/env bash
# Удаление MiHomo VPN TUN Panel.
#   sudo ./uninstall.sh          — остановить и удалить код/юниты, данные оставить
#   sudo ./uninstall.sh --purge  — удалить также /etc/vpn-tun (секреты и подписки)
set -euo pipefail

PREFIX="${VPN_TUN_BASE:-/etc/vpn-tun}"
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

[ "$(id -u)" -eq 0 ] || { echo "Запустите от root"; exit 1; }

echo "==> Остановка сервисов..."
systemctl disable --now vpn-tun.service 2>/dev/null || true
systemctl disable --now vpn-tun-web.service 2>/dev/null || true
systemctl disable --now vpn-rtt.timer 2>/dev/null || true
systemctl stop vpn-rtt.service 2>/dev/null || true

echo "==> Удаление systemd-юнитов..."
rm -f /etc/systemd/system/vpn-tun.service \
      /etc/systemd/system/vpn-tun-web.service \
      /etc/systemd/system/vpn-rtt.service \
      /etc/systemd/system/vpn-rtt.timer
systemctl daemon-reload

if [ "$PURGE" -eq 1 ]; then
  echo "==> Удаление ${PREFIX} (подписки, ключи, конфиги)..."
  rm -rf "$PREFIX"
  echo "==> Удаление /usr/local/bin/mihomo..."
  rm -f /usr/local/bin/mihomo
else
  echo "==> Данные в ${PREFIX} сохранены (для полного удаления: --purge)."
fi

echo "Готово."
