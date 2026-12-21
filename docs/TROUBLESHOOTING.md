# Диагностика и типовые проблемы

## Быстрая диагностика

```bash
systemctl status vpn-tun vpn-tun-web vpn-rtt.timer --no-pager
journalctl -u vpn-tun -n 80 --no-pager
journalctl -u vpn-tun-web -n 80 --no-pager

# Проверка конфига Mihomo без перезапуска
mihomo -t -d /etc/vpn-tun/mihomo -f /etc/vpn-tun/config.yaml

# TUN и правила
ip -4 addr show tun0
ip rule show | grep 0x1e240
ip route show table 2022 | head

# Clash API
SEC=$(cat /etc/vpn-tun/clash-secret)
curl -s -H "Authorization: Bearer $SEC" http://127.0.0.1:9090/version
curl -s -H "Authorization: Bearer $SEC" http://127.0.0.1:9090/proxies \
  | python3 -m json.tool | head -40
```

## Панель не открывается

1. Сервис запущен? `systemctl status vpn-tun-web`.
2. Порт слушается? `ss -lntp | grep 60001`.
3. Локальная проверка: `curl -k -I https://127.0.0.1:60001/login` (ждём 200).
4. Фаервол открыт? `ufw status` / `nft list ruleset`.
5. Сертификат существует и читается?

```bash
ls -l /etc/vpn-tun/certs/
systemctl cat vpn-tun-web | grep VPN_TUN_
journalctl -u vpn-tun-web -n 30 --no-pager
```

Если в логе `FileNotFoundError` или `SSL_CTX_use_PrivateKey`, проверьте пути
`VPN_TUN_CERT` / `VPN_TUN_KEY` в юните: файлы должны существовать и подходить
друг к другу. Установщик сохраняет рабочие пути при обновлении, а новый
самоподписанный сертификат создаёт только если другого нет.

## Не знаю пароль администратора

Если в `/etc/vpn-tun` нет `users.json`, создайте администратора (пароль
запрашивается скрыто и сохраняется только как хеш):

```bash
python3 /etc/vpn-tun/webui.py --init-admin
```

Если `users.json` уже есть, а пароль забыт — можно сбросить пользователей
(удалит всех пользователей панели, туннель не пострадает):

```bash
systemctl stop vpn-tun-web
mv /etc/vpn-tun/users.json /etc/vpn-tun/users.json.bak
python3 /etc/vpn-tun/webui.py --init-admin
systemctl start vpn-tun-web
```

Новый администратор `admin` создаётся с паролем, который вы введёте; в
`users.json` снова сохраняется только хеш. После успешного входа резервный
`users.json.bak` лучше удалить.

После 8 неудачных попыток входа логин временно блокируется на 10 минут.
Блокировка хранится в памяти процесса — перезапуск `vpn-tun-web` её сбрасывает.

## `vpn-tun` не запускается

```bash
journalctl -u vpn-tun -n 40 --no-pager
```

Частые причины:

| Ошибка | Причина / решение |
|---|---|
| `config file not found` | конфиг ещё не сгенерирован — нажмите «Применить» в панели |
| `mihomo check: ...` при применении | смотрите текст ошибки от `mihomo -t` в ответе панели |
| `operation not permitted` / TUN | нет прав root или `/dev/net/tun`; юнит запускается от root |
| `address already in use` / `tun0` | уже запущен другой TUN-клиент (sing-box/openvpn) — остановите его |
| `ip rule` ошибка | проверьте `ip rule show`, удалите дубликат `fwmark 0x1e240` |
| падение REALITY | см. раздел про REALITY ниже |

Проверьте, что старый sing-box или другой VPN-сервис отключён:
`systemctl list-units --type=service | grep -Ei 'sing|clash|vpn|tun'`.

## Узел есть, но delay `0` / `—`

- `delay` в панели — это **полный HTTPS-запрос через узел** (TCP + TLS/REALITY +
  HTTP). Он всегда в разы больше обычного ping.
- Если замер не проходит, в панели показывается `—`. Это может быть сетевой
  таймаут до самого узла, блокировка новых TCP-соединений (анти-DDoS) или
  нерабочий узел.
- `auto` (url-test) сам исключит медленный узел из выбора.
- Задержка зависит от выходного канала узла: узел с RTT 90 мс может отдавать
  `delay` 1200 мс, если его аплинк медленный.

## RTT (пинг) есть, а delay нет

RTT измеряется TCP-хендшейком до узла в обход туннеля (через физический
интерфейс), а delay — через сам туннель. Если узел принимает TCP, но не
пропускает трафик, RTT будет, а delay — нет. Если узел режет новые TCP,
`rtt.py` автоматически пробует ICMP (`ping`).

`rtt.json` обновляется таймером `vpn-rtt.timer` раз в минуту. Проверить:

```bash
systemctl list-timers vpn-rtt.timer --no-pager
cat /etc/vpn-tun/rtt.json
```

## REALITY: `REALITY Authentication: false`

В логах Mihomo: `REALITY Authentication: false`, узел не подключается.

- Генератор включает `support-x25519mlkem768: true` — гибридный ключ нужен
  современным Xray-серверам.
- Если ваш сервер наоборот не поддерживает X25519MLKEM768, добавьте в
  `vless://` ссылку параметр `support-x25519mlkem768=0`.
- Проверьте `pbk` (public key), `sid` (short id) и `sni`: они должны точно
  совпадать с сервером.
- Убедитесь, что системное время синхронизировано.

## gRPC не подключается

Если у сервера пустой `serviceName`, в ссылке может не быть параметра
`serviceName` вовсе. Генератор передаёт его как `//Tun` — это имя, по которому
Xray регистрирует пустой gRPC-сервис. Если в ссылке указан непустой
`serviceName`, он используется как есть.

Проверьте сгенерированный `config.yaml`:

```bash
grep -A3 'network: grpc' /etc/vpn-tun/config.yaml
```

## XHTTP не работает

- Mihomo поддерживает `network: xhttp` с `xhttp-opts` (`path`, `host`, `mode`,
  `x-padding-bytes`).
- `mode` и `xPaddingBytes` берутся из параметров ссылки или из JSON-поля
  `extra` (формат современных v2ray-клиентов).
- Убедитесь, что сервер и клиент используют одинаковые `path`/`mode`.
- Проверьте версию Mihomo: `mihomo -v` (нужна 1.19.x).

## Ошибка `invalid REALITY short ID`

Short-id должен оставаться строкой, даже если выглядит как число (`03`).
Генератор принудительно квотирует такие значения (`"03"`). Если вы правите
`config.yaml` руками — не снимайте кавычки.

## Нет интернета через TUN / сайты не открываются

```bash
ip -4 addr show tun0          # ожидается 198.18.0.1/30
ip route | head               # default через tun0
ip rule show | grep 0x1e240   # fwmark 0x1e240 -> main
```

- Проверьте статус в панели: «Подключён».
- Убедитесь, что `auto`-группа выбрала живой узел (Обзор → Узлы).
- Проверьте логи: `journalctl -u vpn-tun -f`.
- DNS: Mihomo слушает `127.0.0.1:1053`; системный DNS менять не нужно, трафик
  на 53-й порт перехватывается TUN (`dns-hijack: any:53`).

## RU-сайты идут через VPN или наоборот

Проверьте `routes.json` и порядок правил. При `"bypass_ru": true` суффиксы
`.ru`, `.su`, `.рф`, `.xn--p1ai`, `geosite-ru` и `geoip-ru` идут напрямую.
Если нужно иначе — отключите `bypass_ru` или добавьте правило выше.

## Rule-provider не скачивается

Mihomo тянет `.mrs` из `raw.githubusercontent.com` в
`/etc/vpn-tun/mihomo/rules/`. Если у сервера нет к нему доступа:

- проверьте `journalctl -u vpn-tun | grep -i mrs`;
- скачайте `geosite-ru.mrs` и `geoip-ru.mrs` вручную в этот каталог;
- либо отключите `bypass_ru` в маршрутах (тогда провайдеры не нужны).

## IPv6

Если на сервере нет глобального IPv6, Mihomo не назначает IPv6-адрес на
`tun0` — это штатное поведение (`verifyIP6`). Трафик IPv6 в туннель не пойдёт;
обычно это не мешает, так как сайты доступны по IPv4.

## Панель показывает «есть неприменённые изменения»

Значит, после изменения подписок/конфигов/маршрутов конфиг ещё не собран.
Нажмите «Применить». Если `auto_apply` включён, панель делает это сама после
фонового обновления подписок.

## Где смотреть логи действий пользователей

- `/etc/vpn-tun/audit.log` — JSON Lines, доступен администратору в разделе
  **Логи** → аудит.
- Раздел **Логи** в панели показывает журнал `vpn-tun` (Mihomo) и системную
  информацию.
