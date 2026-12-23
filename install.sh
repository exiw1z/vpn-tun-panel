#!/usr/bin/env bash
# Установщик MiHomo VPN TUN Panel.
# Запускать от root из корня репозитория:  sudo ./install.sh
set -euo pipefail

MIHOMO_VERSION="${MIHOMO_VERSION:-v1.19.35}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
UNIT_FILE="/etc/systemd/system/vpn-tun-web.service"

log()  { printf '\033[1;32m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[ошибка]\033[0m %s\n' "$*" >&2; exit 1; }

unit_env() {
  local var="$1"
  [ -f "$UNIT_FILE" ] || return 0
  sed -n "s/^Environment=${var}=//p" "$UNIT_FILE" | tail -n 1 | tr -d '"'
}

# Приоритет: окружение -> значения из текущего юнита -> значения по умолчанию.
PREFIX="${VPN_TUN_BASE:-$(unit_env VPN_TUN_BASE)}"
PREFIX="${PREFIX:-/etc/vpn-tun}"
PORT="${VPN_TUN_PORT:-$(unit_env VPN_TUN_PORT)}"
PORT="${PORT:-60001}"
BIND="${VPN_TUN_BIND:-$(unit_env VPN_TUN_BIND)}"
BIND="${BIND:-0.0.0.0}"

case "$PREFIX" in
  /*) ;;
  *) die "VPN_TUN_BASE должен быть абсолютным путём" ;;
esac
if printf '%s' "$PREFIX" | grep -q '[[:space:]]'; then
  die "VPN_TUN_BASE не должен содержать пробелы или переводы строк"
fi
if ! printf '%s' "$PORT" | grep -Eq '^[0-9]+$' || [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  die "VPN_TUN_PORT должен быть числом от 1 до 65535"
fi
if ! printf '%s' "$BIND" | grep -Eq '^[A-Za-z0-9:._-]+$'; then
  die "VPN_TUN_BIND содержит недопустимые символы"
fi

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
known_mihomo_sha256() {
  local arch="$1"
  if [ -n "${MIHOMO_SHA256:-}" ]; then
    printf '%s\n' "${MIHOMO_SHA256#sha256:}" | tr 'A-F' 'a-f'
    return 0
  fi
  case "${MIHOMO_VERSION}:${arch}" in
    "v1.19.35:amd64") echo "1230ba33f77f9da3a79583a4ebaacf12c4fb61884a4e9f178e96ced3f685f72a" ;;
    "v1.19.35:arm64") echo "c905e5b269be631c0b0335ea23e26693d168f01ffc6bedcd818f6e7fa86fcf94" ;;
    "v1.19.35:armv7") echo "d25c93042cbb908e84b48a02eb048fd134954d275b79fbe60d1da726614c8a68" ;;
    *) return 1 ;;
  esac
}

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
  local want
  want="$(known_mihomo_sha256 "$arch")" \
    || die "для Mihomo ${MIHOMO_VERSION} (${arch}) нет известной SHA-256; задайте MIHOMO_SHA256=..."
  want="$(printf '%s' "$want" | tr 'A-F' 'a-f')"
  if ! printf '%s' "$want" | grep -Eq '^[0-9a-f]{64}$'; then
    die "MIHOMO_SHA256 должен быть SHA-256 в hex (64 символа)"
  fi

  log "Скачивание Mihomo ${MIHOMO_VERSION} (${arch}) с проверкой SHA-256..."
  local tmpgz newbin got
  tmpgz="$(mktemp "${TMPDIR:-/tmp}/mihomo.XXXXXX.gz")"
  newbin="$(mktemp /usr/local/bin/mihomo.new.XXXXXX)"
  if ! curl -fsSL --retry 3 --connect-timeout 20 -o "$tmpgz" "$url"; then
    rm -f "$tmpgz" "$newbin"
    die "не удалось скачать Mihomo: $url"
  fi
  got="$(sha256sum "$tmpgz" | awk '{print $1}')"
  if [ "$got" != "$want" ]; then
    rm -f "$tmpgz" "$newbin"
    die "SHA-256 Mihomo не совпадает: ожидалось ${want}, получено ${got}"
  fi
  if ! gzip -dc "$tmpgz" > "$newbin"; then
    rm -f "$tmpgz" "$newbin"
    die "не удалось распаковать Mihomo"
  fi
  rm -f "$tmpgz"
  chmod 755 "$newbin"
  mv -f "$newbin" /usr/local/bin/mihomo
  log "SHA-256 Mihomo подтверждён."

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
DEFAULT_CERT="$CERT_DIR/fullchain.pem"
DEFAULT_KEY="$CERT_DIR/privkey.pem"
LEGACY_CERT="/root/cert/ip/fullchain.pem"
LEGACY_KEY="/root/cert/ip/privkey.pem"
PRIMARY_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "$PRIMARY_IP" ] || PRIMARY_IP="127.0.0.1"

cert_pair_ok() {
  local cert="${1:-}" key="${2:-}" cpub kpub
  [ -n "$cert" ] && [ -n "$key" ] && [ -s "$cert" ] && [ -s "$key" ] || return 1
  cpub="$(openssl x509 -in "$cert" -pubkey -noout 2>/dev/null)" || return 1
  kpub="$(openssl pkey -in "$key" -pubout 2>/dev/null)" || return 1
  [ -n "$cpub" ] && [ "$cpub" = "$kpub" ]
}

cert_is_self_signed() {
  local cert="$1" issuer subject
  issuer="$(openssl x509 -in "$cert" -noout -issuer 2>/dev/null | sed 's/^issuer=//')" || return 1
  subject="$(openssl x509 -in "$cert" -noout -subject 2>/dev/null | sed 's/^subject=//')" || return 1
  [ -n "$issuer" ] && [ "$issuer" = "$subject" ]
}

CERT_FILE=""
KEY_FILE=""
CERT_SOURCE=""

# Приоритет: явные переменные окружения -> пути из текущего юнита ->
# существующий сертификат по умолчанию -> старая установка /root/cert/ip ->
# новый самоподписанный сертификат. Существующие файлы не перезаписываются.
if [ -n "${VPN_TUN_CERT:-}" ] || [ -n "${VPN_TUN_KEY:-}" ]; then
  [ -n "${VPN_TUN_CERT:-}" ] && [ -n "${VPN_TUN_KEY:-}" ] \
    || die "задайте обе переменные VPN_TUN_CERT и VPN_TUN_KEY"
  cert_pair_ok "$VPN_TUN_CERT" "$VPN_TUN_KEY" \
    || die "VPN_TUN_CERT / VPN_TUN_KEY: файлы не найдены, не читаются или не подходят друг к другу"
  CERT_FILE="$VPN_TUN_CERT"
  KEY_FILE="$VPN_TUN_KEY"
  CERT_SOURCE="пути из переменных окружения"
elif [ -f "$UNIT_FILE" ] && { [ -n "$(unit_env VPN_TUN_CERT)" ] || [ -n "$(unit_env VPN_TUN_KEY)" ]; }; then
  OLD_CERT="$(unit_env VPN_TUN_CERT)"
  OLD_KEY="$(unit_env VPN_TUN_KEY)"
  cert_pair_ok "$OLD_CERT" "$OLD_KEY" \
    || die "юнит vpn-tun-web указывает на VPN_TUN_CERT=${OLD_CERT:-—} / VPN_TUN_KEY=${OLD_KEY:-—}, но файлы отсутствуют или не подходят друг к другу. Исправьте пути или передайте VPN_TUN_CERT/VPN_TUN_KEY при запуске install.sh"
  if [ "$OLD_CERT" = "$DEFAULT_CERT" ] && cert_is_self_signed "$OLD_CERT" \
     && cert_pair_ok "$LEGACY_CERT" "$LEGACY_KEY" \
     && ! cert_is_self_signed "$LEGACY_CERT"; then
    CERT_FILE="$LEGACY_CERT"
    KEY_FILE="$LEGACY_KEY"
    CERT_SOURCE="найден доверенный сертификат из прежней установки"
  else
    CERT_FILE="$OLD_CERT"
    KEY_FILE="$OLD_KEY"
    CERT_SOURCE="сохранены пути из текущего юнита"
  fi
elif cert_pair_ok "$DEFAULT_CERT" "$DEFAULT_KEY"; then
  CERT_FILE="$DEFAULT_CERT"
  KEY_FILE="$DEFAULT_KEY"
  CERT_SOURCE="существующий сертификат"
elif cert_pair_ok "$LEGACY_CERT" "$LEGACY_KEY"; then
  CERT_FILE="$LEGACY_CERT"
  KEY_FILE="$LEGACY_KEY"
  CERT_SOURCE="найден существующий сертификат"
fi

if [ -z "$CERT_FILE" ]; then
  CERT_FILE="$DEFAULT_CERT"
  KEY_FILE="$DEFAULT_KEY"
  log "Генерация самоподписанного сертификата для панели..."
  install -d -m 700 "$CERT_DIR"
  SAN="IP:${PRIMARY_IP},IP:127.0.0.1,DNS:$(hostname)"
  TMP_KEY="$(mktemp "$CERT_DIR/.privkey.XXXXXX")"
  TMP_CERT="$(mktemp "$CERT_DIR/.fullchain.XXXXXX")"
  trap 'rm -f "$TMP_KEY" "$TMP_CERT"' EXIT
  openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
    -keyout "$TMP_KEY" -out "$TMP_CERT" \
    -subj "/CN=${PRIMARY_IP}" -addext "subjectAltName=${SAN}" >/dev/null 2>&1 \
    || die "не удалось создать сертификат"
  chmod 600 "$TMP_KEY"
  chmod 644 "$TMP_CERT"
  mv -f "$TMP_KEY" "$KEY_FILE"
  mv -f "$TMP_CERT" "$CERT_FILE"
  trap - EXIT
  log "Сертификат: ${CERT_FILE} (CN=${PRIMARY_IP})"
else
  log "Сертификат панели: ${CERT_FILE} (${CERT_SOURCE})"
  log "Ключ панели: ${KEY_FILE}"
fi
if ! openssl x509 -in "$CERT_FILE" -noout -checkend 0 >/dev/null 2>&1; then
  warn "Срок действия сертификата истёк: ${CERT_FILE}"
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
install -m 644 "$REPO_DIR/systemd/vpn-tun-web.service" "$UNIT_FILE.tmp"
python3 - "$UNIT_FILE.tmp" "$CERT_FILE" "$KEY_FILE" "$PREFIX" "$PORT" "$BIND" <<'PY'
import sys
path, cert, key, base, port, bind = sys.argv[1:7]
for name, value in (('cert', cert), ('key', key), ('base', base),
                    ('port', port), ('bind', bind)):
    if not value or any(ch in value for ch in '\r\n'):
        raise SystemExit(f'некорректное значение {name}')
replacements = {
    'Environment=VPN_TUN_BASE=': f'Environment=VPN_TUN_BASE={base}\n',
    'Environment=VPN_TUN_PORT=': f'Environment=VPN_TUN_PORT={port}\n',
    'Environment=VPN_TUN_BIND=': f'Environment=VPN_TUN_BIND={bind}\n',
    'Environment=VPN_TUN_CERT=': f'Environment=VPN_TUN_CERT={cert}\n',
    'Environment=VPN_TUN_KEY=': f'Environment=VPN_TUN_KEY={key}\n',
    'ExecStart=': f'ExecStart=/usr/bin/python3 {base}/webui.py\n',
    'ReadWritePaths=': f'ReadWritePaths={base}\n',
}
with open(path, encoding='utf-8') as f:
    lines = f.readlines()
seen = {k: False for k in replacements}
out = []
for line in lines:
    for prefix, replacement in replacements.items():
        if line.startswith(prefix):
            out.append(replacement)
            seen[prefix] = True
            break
    else:
        out.append(line)
missing = [k for k, v in seen.items() if not v]
if missing:
    raise SystemExit('в шаблоне vpn-tun-web.service нет строк: ' +
                     ', '.join(missing))
with open(path, 'w', encoding='utf-8') as f:
    f.writelines(out)
PY
install -m 644 "$UNIT_FILE.tmp" "$UNIT_FILE"
rm -f "$UNIT_FILE.tmp"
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
