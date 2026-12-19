#!/usr/bin/env bash
# Установщик MiHomo VPN TUN Panel.
# Запускать от root из корня репозитория:  sudo ./install.sh
set -euo pipefail

MIHOMO_VERSION="${MIHOMO_VERSION:-v1.19.35}"
PREFIX="${VPN_TUN_BASE:-/etc/vpn-tun}"
PORT="${VPN_TUN_PORT:-60001}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[ошибка]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "запустите скрипт от root (sudo ./install.sh)"
[ -f "$REPO_DIR/app/webui.py" ] || die "запустите скрипт из корня репозитория"

# ------------------------------------------------------------------ зависимости
if command -v apt-get >/dev/null 2>&1; then
  log "Установка системных пакетов (python3, PyYAML, openssl, curl, iproute2)..."
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
    python3 python3-yaml openssl curl ca-certificates iproute2 gzip >/dev/null
else
  warn "apt-get не найден. Убедитесь, что установлены: python3, PyYAML, openssl, curl, iproute2, gzip."
fi
command -v python3 >/dev/null 2>&1 || die "не найден python3"
python3 -c 'import yaml' 2>/dev/null || die "не найден модуль PyYAML (python3-yaml)"
command -v openssl >/dev/null 2>&1 || die "не найден openssl"
command -v curl >/dev/null 2>&1 || die "не найден curl"

# ------------------------------------------------------------------ Mihomo
install_mihomo() {
  if [ -x /usr/local/bin/mihomo ]; then
    local have
    have="$(/usr/local/bin/mihomo -v 2>/dev/null | head -1 || true)"
    if printf '%s' "$have" | grep -q "${MIHOMO_VERSION#v}"; then
      log "Mihomo уже установлен: $have"
      return
    fi
    log "Замена Mihomo на ${MIHOMO_VERSION} (было: ${have:-неизвестно})"
  fi

  local arch
  case "$(uname -m)" in
    x86_64|amd64)  arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    armv7l|armv7)  arch=armv7 ;;
    *) die "неподдерживаемая архитектура: $(uname -m)" ;;
  esac

  local url="https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/mihomo-linux-${arch}-${MIHOMO_VERSION}.gz"
  log "Скачивание Mihomo ${MIHOMO_VERSION} (${arch})..."
  curl -fsSL --retry 3 --connect-timeout 20 "$url" | gzip -dc > /usr/local/bin/mihomo.new \
    || die "не удалось скачать Mihomo: $url"
  chmod 755 /usr/local/bin/mihomo.new
  mv -f /usr/local/bin/mihomo.new /usr/local/bin/mihomo

  local ver
  ver="$(/usr/local/bin/mihomo -v 2>/dev/null | head -1 || true)"
  log "Установлен: $ver"
  if ! printf '%s' "$ver" | grep -q 'with_gvisor'; then
    warn "Сборка Mihomo без with_gvisor: TUN-стек gvisor может не работать."
  fi
}
install_mihomo

# ------------------------------------------------------------------ файлы приложения
log "Копирование приложения в ${PREFIX}..."
install -d -m 755 "$PREFIX"
cp -a "$REPO_DIR/app/." "$PREFIX/"
chmod 755 "$PREFIX/gen.py" "$PREFIX/webui.py" "$PREFIX/rtt.py"
rm -rf "$PREFIX/__pycache__"

# Значения по умолчанию — только если файлов ещё нет.
[ -f "$PREFIX/routes.json" ]   || install -m 600 "$REPO_DIR/examples/routes.example.json"   "$PREFIX/routes.json"
[ -f "$PREFIX/settings.json" ] || install -m 600 "$REPO_DIR/examples/settings.example.json" "$PREFIX/settings.json"

# ------------------------------------------------------------------ TLS-сертификат панели
CERT_DIR="$PREFIX/certs"
CERT_FILE="$CERT_DIR/fullchain.pem"
KEY_FILE="$CERT_DIR/privkey.pem"
PRIMARY_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "$PRIMARY_IP" ] || PRIMARY_IP="127.0.0.1"
if [ ! -s "$CERT_FILE" ] || [ ! -s "$KEY_FILE" ]; then
  log "Генерация самоподписанного сертификата для панели..."
  install -d -m 700 "$CERT_DIR"
  SAN="IP:${PRIMARY_IP},IP:127.0.0.1,DNS:$(hostname)"
  openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
    -keyout "$KEY_FILE" -out "$CERT_FILE" \
    -subj "/CN=${PRIMARY_IP}" -addext "subjectAltName=${SAN}" >/dev/null 2>&1 \
    || die "не удалось создать сертификат"
  chmod 600 "$KEY_FILE"
  chmod 644 "$CERT_FILE"
  log "Сертификат: ${CERT_FILE} (CN=${PRIMARY_IP})"
else
  log "Сертификат панели уже есть: ${CERT_FILE}"
fi

# ------------------------------------------------------------------ первичный администратор
if VPN_TUN_BASE="$PREFIX" python3 - "$PREFIX" <<'PY'
import json, os, sys
try:
    with open(os.path.join(sys.argv[1], 'users.json'), encoding='utf-8') as f:
        sys.exit(0 if json.load(f).get('users') else 1)
except Exception:
    sys.exit(1)
PY
then
  log "Пользователи уже настроены — пароль администратора не изменяется."
else
  log "Создание администратора admin: задайте пароль (ввод не отображается)."
  VPN_TUN_BASE="$PREFIX" python3 "$PREFIX/webui.py" --init-admin \
    || die "администратор не создан; запустите install.sh ещё раз в терминале"
fi

# ------------------------------------------------------------------ systemd
log "Установка systemd-юнитов..."
install -m 644 "$REPO_DIR/systemd/vpn-tun.service"     /etc/systemd/system/vpn-tun.service
install -m 644 "$REPO_DIR/systemd/vpn-tun-web.service" /etc/systemd/system/vpn-tun-web.service
install -m 644 "$REPO_DIR/systemd/vpn-rtt.service"     /etc/systemd/system/vpn-rtt.service
install -m 644 "$REPO_DIR/systemd/vpn-rtt.timer"       /etc/systemd/system/vpn-rtt.timer

systemctl daemon-reload
systemctl enable vpn-tun-web.service >/dev/null 2>&1 || true
systemctl enable vpn-rtt.timer >/dev/null 2>&1 || true
systemctl restart vpn-tun-web.service
systemctl start vpn-rtt.timer

echo
log "Готово. Панель запущена."
echo
echo "  Адрес:      https://${PRIMARY_IP}:${PORT}/"
echo "  Логин:      admin"
echo "  Пароль:     заданный при установке (хранится только как хеш)"
echo "  Логи:       journalctl -u vpn-tun-web -f"
echo
echo "Дальше:"
echo "  1. Войдите в панель под admin и паролем, который вы задали."
echo "  2. Добавьте подписку или отдельные vless:// конфиги."
echo "  3. Нажмите «Применить» — конфиг Mihomo будет собран и проверен."
echo "  4. Разрешите автозапуск туннеля:  systemctl enable vpn-tun"
echo "  5. Откройте порт ${PORT}/tcp в фаерволе (если он включён)."
echo
[ -n "${PRIMARY_IP:-}" ] && [ "$PRIMARY_IP" != "127.0.0.1" ] && \
  echo "  Проверка: curl -k https://${PRIMARY_IP}:${PORT}/login" || true
