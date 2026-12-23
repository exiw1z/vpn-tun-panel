# Установка и настройка

Инструкция рассчитана на чистый сервер Debian 12 / Ubuntu 22.04+ с root-доступом.
Все команды выполняются от root (`sudo -i`).

## 1. Подготовка сервера

Нужны `systemd`, `python3` с PyYAML, `openssl`, `curl`, `iproute2`, `gzip`
и поддержка TUN в ядре (обычно есть по умолчанию).

```bash
apt-get update
apt-get install -y python3 python3-yaml openssl curl ca-certificates iproute2 gzip
python3 -c 'import yaml; print(yaml.__version__)'
ls -l /dev/net/tun
```

Если `/dev/net/tun` отсутствует, включите модуль и перезагрузитесь:

```bash
modprobe tun
ls -l /dev/net/tun
```

Проверьте, что системное время синхронизировано (TLS/REALITY чувствительны
к часам): `timedatectl status`.

## 2. Установка Mihomo

Проект проверен на **Mihomo v1.19.35**. Бинарник в репозиторий не входит —
скачайте его из официальных релизов:

```bash
VERSION=v1.19.35
case "$(uname -m)" in
  x86_64)  ARCH=amd64 ;;
  aarch64) ARCH=arm64 ;;
  armv7l)  ARCH=armv7 ;;
  *) echo "неподдерживаемая архитектура"; exit 1 ;;
esac
curl -fsSL --retry 3 \
  "https://github.com/MetaCubeX/mihomo/releases/download/${VERSION}/mihomo-linux-${ARCH}-${VERSION}.gz" \
  | gzip -dc > /usr/local/bin/mihomo
chmod 755 /usr/local/bin/mihomo
mihomo -v
```

В выводе `mihomo -v` должно быть `with_gvisor` — это сборка с TUN-стеком
gVisor. Если его нет, возьмите стандартный релиз Mihomo (не `compatible`).

## 3. Копирование приложения

Из корня склонированного репозитория:

```bash
install -d -m 755 /etc/vpn-tun
cp -a app/. /etc/vpn-tun/
chmod 755 /etc/vpn-tun/gen.py /etc/vpn-tun/webui.py /etc/vpn-tun/rtt.py
rm -rf /etc/vpn-tun/__pycache__

cp examples/routes.example.json /etc/vpn-tun/routes.json
cp examples/settings.example.json /etc/vpn-tun/settings.json
chmod 600 /etc/vpn-tun/routes.json /etc/vpn-tun/settings.json
```

`app/` содержит:

```
gen.py      генератор config.yaml
libvpn.py   подписки, разбор vless://, routes/settings
webui.py    HTTP API панели
rtt.py      замер сетевого RTT до узлов
static/     CSS/JS/шрифты/флаги
templates/  panel.html, login.html
```

## 4. TLS-сертификат панели

Панель работает только по HTTPS. Для первого запуска достаточно
самоподписанного сертификата; браузер покажет предупреждение, которое нужно
принять один раз.

```bash
install -d -m 700 /etc/vpn-tun/certs
IP=$(hostname -I | awk '{print $1}')
openssl req -x509 -nodes -newkey rsa:2048 -days 825 \
  -keyout /etc/vpn-tun/certs/privkey.pem \
  -out /etc/vpn-tun/certs/fullchain.pem \
  -subj "/CN=${IP}" \
  -addext "subjectAltName=IP:${IP},IP:127.0.0.1,DNS:$(hostname)"
chmod 600 /etc/vpn-tun/certs/privkey.pem
```

Для публичного доступа лучше выпустить доверенный сертификат (Let's Encrypt
через DNS-01 или отдельный реверс-прокси). Установщик не перезаписывает
существующий сертификат и запоминает выбранные пути в `vpn-tun-web.service`.
Свои файлы можно передать при установке или обновлении:

```bash
sudo env VPN_TUN_CERT=/path/fullchain.pem VPN_TUN_KEY=/path/privkey.pem ./install.sh
```

Он проверит, что сертификат и ключ читаются и подходят друг к другу. При
следующих запусках `install.sh` берёт пути из текущего юнита, поэтому
автоматическое продление сертификата по тем же путям продолжится без сброса.
Если файлы уже лежат в `/etc/vpn-tun/certs`, их можно не указывать.

## 5. systemd-юниты

```bash
cp systemd/vpn-tun.service systemd/vpn-tun-web.service \
   systemd/vpn-rtt.service systemd/vpn-rtt.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now vpn-tun-web.service
systemctl enable --now vpn-rtt.timer
```

Юнит `vpn-tun-web` задаёт пути к сертификатам:

```ini
Environment=VPN_TUN_BASE=/etc/vpn-tun
Environment=VPN_TUN_PORT=60001
Environment=VPN_TUN_BIND=0.0.0.0
Environment=VPN_TUN_CERT=/etc/vpn-tun/certs/fullchain.pem
Environment=VPN_TUN_KEY=/etc/vpn-tun/certs/privkey.pem
```

Если используются свои пути или порт, `install.sh` подставит значения из
переменных окружения (`VPN_TUN_BASE`, `VPN_TUN_PORT`, `VPN_TUN_BIND`,
`VPN_TUN_CERT`, `VPN_TUN_KEY`) и сохранит их в юните при следующих обновлениях.
Архив Mihomo проверяется по SHA-256; для нестандартной версии можно передать
`MIHOMO_SHA256=<hex>`.

`vpn-tun.timer`/`vpn-rtt.service` раз в 60 секунд обновляют `rtt.json`
(сетевой пинг до узлов, который видно в панели). Туннель `vpn-tun.service`
пока не запускаем: сначала нужно создать конфиг через панель.

## 6. Первый администратор

`install.sh` при установке сам спрашивает пароль администратора `admin`:
ввод скрыт, пароль запрашивается дважды (не менее 8 символов). В
`/etc/vpn-tun/users.json` сохраняется только солёный хеш (scrypt); исходный
пароль нигде не записывается, файл `initial-password` не создаётся.

При ручной установке (или если `users.json` удалён) создайте администратора
командой:

```bash
python3 /etc/vpn-tun/webui.py --init-admin
```

Она так же спросит пароль в терминале и запишет только его хеш. Для
неинтерактивной установки можно один раз задать `VPN_TUN_ADMIN_PASSWORD` в
окружении на время создания администратора; хранить его в юните сервиса не
нужно.

Проверьте сервисы:

```bash
systemctl status vpn-tun-web --no-pager
journalctl -u vpn-tun-web -n 20 --no-pager
curl -k -I https://127.0.0.1:60001/login
```

Ожидается `HTTP/1.1 200 OK`.

## 7. Фаервол и доступ

Откройте порт панели (по умолчанию `60001/tcp`). **Не закрывайте SSH-порт**,
через который вы подключены.

UFW:

```bash
ufw allow 60001/tcp
ufw status
```

nftables/iptables — откройте `tcp dport 60001` в вашей таблице INPUT.

Проверьте доступ из браузера: `https://<IP-сервера>:60001/`.
Примите предупреждение самоподписанного сертификата, войдите под `admin`
и паролем, который вы задали при установке.

При необходимости пароль можно сменить позже в разделе **Пользователи**.

## 8. Подписка и первый запуск туннеля

1. **Подписки** → «Добавить подписку» → вставьте URL (http/https) или
   переключитесь на ручное добавление и вставьте `vless://` ссылки.
   Поддерживаются обычный и base64-список ссылок.
2. Убедитесь, что нужные конфиги включены (переключатели в **Конфиги**).
   По умолчанию включаются все поддерживаемые узлы.
3. **Маршруты** — проверьте правила: по умолчанию RU-домены/IP и приватные
   сети идут напрямую, остальное — через `proxy`. При необходимости добавьте
   свои правила и нажмите «Сохранить».
4. Нажмите **«Применить»** вверху (или в баннере неприменённых изменений).
   Панель соберёт `config.yaml`, проверит его `mihomo -t`, заменит конфиг
   и перезапустит `vpn-tun.service`. При ошибке проверки конфиг не меняется.
5. Откройте **Обзор**: статус должен стать «Подключён», появится внешний IP,
   а в списке узлов — `delay` (полный запрос через прокси) и RTT (пинг до узла).

Включите автозапуск туннеля при загрузке:

```bash
systemctl enable vpn-tun
```

Проверка вручную:

```bash
systemctl is-active vpn-tun vpn-tun-web
ip -4 addr show tun0
ip rule show | grep 0x1e240
mihomo -t -d /etc/vpn-tun/mihomo -f /etc/vpn-tun/config.yaml
```

`ip rule` должен содержать строку вида
`8000: from all fwmark 0x1e240 lookup main`.

## 9. Первое применение: что происходит под капотом

- `webui.py` сохраняет выбранные узлы и маршруты в `configs.json` / `applied.json`.
- `gen.py` строит `/etc/vpn-tun/config.yaml`:
  - `tun` (`device: tun0`, `stack: gvisor`, `mtu: 1500`, `auto-route`,
    `auto-detect-interface`, `dns-hijack: any:53`, `routing-mark: 123456`);
  - DNS (`redir-host`, `listen: 127.0.0.1:1053`, локальный `77.88.8.8`,
    удалённый DoH `https://1.1.1.1/dns-query#proxy`);
  - 9 (или сколько есть) VLESS-прокси;
  - группы `proxy` (select) и `auto` (url-test);
  - правила и `rule-providers` `.mrs` (скачиваются Mihomo автоматически);
- временный конфиг проверяется `mihomo -t` и только потом заменяет рабочий;
- `systemctl restart vpn-tun` поднимает TUN.

## 10. Автообновление подписок

Подписки перезагружаются фоновым циклом панели (примерно раз в 15 минут,
если включено). В **Система** / **Подписки** доступны ручные кнопки
«Обновить подписки» и переключатель «Применять обновления подписок
автоматически». При авто-применении панель сама пересобирает конфиг и
перезапускает туннель, когда меняется набор узлов.

## 11. Обновление проекта

```bash
cd vpn-tun-panel
git pull
sudo ./install.sh
```

Установщик перезапишет только код в `/etc/vpn-tun`, не трогая
`subscriptions.json`, `users.json`, `config.yaml`, `routes.json`, `settings.json`
и секреты. Сервис `vpn-tun-web` перезапустится, туннель продолжит работать.
Если обновился `gen.py`, нажмите «Применить» в панели.

Ручное обновление без `install.sh`:

```bash
cp -a app/. /etc/vpn-tun/
chmod 755 /etc/vpn-tun/gen.py /etc/vpn-tun/webui.py /etc/vpn-tun/rtt.py
systemctl restart vpn-tun-web
```

## 12. Резервная копия и восстановление

Все данные и секреты — в `/etc/vpn-tun`:

```bash
tar -C /etc -czf vpn-tun-backup-$(date +%F).tar.gz vpn-tun
```

**Архив содержит приватные ключи, UUID узлов, ссылки подписок и хэши паролей.**
Храните его зашифрованным и не выкладывайте.

Восстановление на новом сервере:

```bash
# установите пакеты и Mihomo (шаги 1–2), затем
tar -C /etc -xzf vpn-tun-backup-2026-12-19.tar.gz
cp systemd/* /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now vpn-tun-web vpn-rtt.timer
systemctl enable --now vpn-tun   # после проверки конфига
```

## 13. Удаление

```bash
sudo ./uninstall.sh          # остановит сервисы, удалит код и юниты, данные останутся
sudo ./uninstall.sh --purge  # дополнительно удалит /etc/vpn-tun и бинарник Mihomo
```

Если удаляли вручную, не забудьте `ip rule del fwmark 0x1e240 lookup main pref 8000`
(юнит делает это сам при остановке).
