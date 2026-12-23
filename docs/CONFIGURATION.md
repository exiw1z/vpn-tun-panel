# Конфигурация

## Переменные окружения

Все настройки читаются из окружения процесса (удобно задавать в systemd-юните
или drop-in файле `systemctl edit vpn-tun-web`).

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `VPN_TUN_BASE` | `/etc/vpn-tun` | каталог с данными и кодом |
| `VPN_TUN_PORT` | `60001` | порт HTTPS-панели |
| `VPN_TUN_BIND` | `0.0.0.0` | адрес прослушивания панели |
| `VPN_TUN_CERT` | `/etc/vpn-tun/certs/fullchain.pem` | сертификат TLS |
| `VPN_TUN_KEY` | `/etc/vpn-tun/certs/privkey.pem` | приватный ключ TLS |
| `VPN_TUN_SVC` | `vpn-tun` | имя systemd-юнита туннеля |
| `VPN_TUN_CLASH` | `http://127.0.0.1:9090` | адрес Clash API Mihomo |
| `VPN_TUN_MIHOMO` | `/usr/local/bin/mihomo` | путь к бинарнику Mihomo |
| `VPN_TUN_ADMIN_PASSWORD` | — | необязательный неинтерактивный пароль admin при первичном создании (`webui.py --init-admin` / панель); в обычной установке пароль спрашивается с клавиатуры |
| `VPN_TUN_ALLOW_PRIVATE_SUBS` | `0` | `1` разрешает подписки на приватные IP |
| `VPN_TUN_ALLOW_PRIVATE_NODES` | `0` | `1` разрешает узлы VLESS с приватными IP и локальными именами |
| `VPN_TUN_DRY` | `0` | `1` — не перезапускать сервисы (отладка) |
| `MIHOMO_SHA256` | — | SHA-256 архива Mihomo для `install.sh` (для `v1.19.35` известен и проверяется автоматически; для другой версии нужно задать) |

Юнит `systemd/vpn-tun-web.service` из репозитория уже задаёт `VPN_TUN_BASE`,
`VPN_TUN_PORT`, `VPN_TUN_BIND`, `VPN_TUN_CERT` и `VPN_TUN_KEY`.
`install.sh` сохраняет пути к сертификату и значения `VPN_TUN_BASE`/`PORT`/`BIND`
из текущего юнита при последующих обновлениях.

## Файлы состояния в `/etc/vpn-tun`

| Файл | Кто пишет | Комментарий |
|---|---|---|
| `subscriptions.json` | панель | подписки, URL, время последнего обновления |
| `configs.json` | панель | ручные конфиги, переименования, вкл/выкл |
| `applied.json` | панель | снимок применённых узлов и маршрутов |
| `routes.json` | панель | маршрутизация и DNS |
| `settings.json` | панель | автообновление, интервал url-test |
| `users.json` | панель | пользователи, солёные хеши паролей (scrypt/PBKDF2) |
| `audit.log` | панель | журнал действий, JSON Lines (ротация при 2 МБ, хранятся `.1`–`.3`) |
| `config.yaml` | `gen.py` | итоговый конфиг Mihomo |
| `applied.json` / `configs.json` | панель | содержат UUID/ключи — **секретны** |
| `clash-secret` | панель/`gen.py` | bearer-токен Clash API |
| `rtt.json` | `rtt.py` | последние RTT до узлов |
| `cities.json` | администратор | необязательная карта `IP → город` |

Права: каталог доступен только root, секретные файлы — `600`.

## Формат ссылок и подписок

Поддерживаются только ссылки `vless://uuid@host:port?params#name`.
Подписка — это либо построчный список таких ссылок, либо base64 от него
(в том числе с padding и без). Ссылки других схем пропускаются и попадают
в панель как неподдерживаемые.

Разбираемые параметры:

| Параметр | Назначение |
|---|---|
| `type` | `tcp` (по умолчанию), `grpc`, `ws`, `http`, `httpupgrade`, `xhttp` |
| `security` | `none`, `tls`, `reality` |
| `sni` | SNI / server name |
| `fp` | client fingerprint (`chrome`, `firefox`, `safari`, `random`, …) |
| `alpn` | список через запятую |
| `flow` | например `xtls-rprx-vision` |
| `pbk`, `sid` | REALITY public key и short id |
| `serviceName` | gRPC service name |
| `path`, `host` | путь и Host для ws/http/httpupgrade/xhttp |
| `mode`, `x_padding_bytes`, `extra` | XHTTP: `mode`, `xPaddingBytes` из JSON-поля `extra` |
| `support-x25519mlkem768` | `0` отключает гибридный ключ REALITY |

Особенности Mihomo, которые учитывает генератор:

- **REALITY + X25519MLKEM768** включён по умолчанию
  (`support-x25519mlkem768: true`). Большинство современных серверов требуют
  его; отключить для конкретного узла можно `support-x25519mlkem768=0`.
- **gRPC с пустым service name** передаётся как `//Tun` (Xray регистрирует
  пустое имя по этому пути; Mihomo по умолчанию использует `GunService`).
- **`short-id`**, похожий на число (`03`), принудительно квотируется в YAML,
  чтобы не превратиться в число.
- **IPv6 на TUN** Mihomo назначает только если на хосте есть глобальный IPv6
  (`verifyIP6`). На IPv4-only сервере `tun0` остаётся с IPv4.

## `routes.json`

```json
{
  "version": 1,
  "default_outbound": "proxy",
  "bypass_private": true,
  "bypass_ru": true,
  "dns_ru_local": true,
  "dns_local": "77.88.8.8",
  "dns_remote": "1.1.1.1",
  "rules": []
}
```

| Поле | Описание |
|---|---|
| `default_outbound` | `proxy`, `direct` или `block` для всего, что не совпало |
| `bypass_private` | `GEOIP,LAN,DIRECT` (приватные сети напрямую) |
| `bypass_ru` | RU-домены/суффиксы и `geosite/geoip:ru` (RU в `meta-rules-dat`) напрямую |
| `dns_ru_local` | RU-домены резолвятся локальным DNS (`dns_local`) |
| `dns_local` | IP локального DNS, по умолчанию `77.88.8.8` |
| `dns_remote` | IP/хост DoH, по умолчанию `1.1.1.1` |
| `rules` | пользовательские правила (см. ниже) |

Правило:

```json
{
  "type": "domain_suffix",
  "values": ["example.org", ".example.net"],
  "action": "direct",
  "enabled": true
}
```

Доступные `type`:

| type | Значения |
|---|---|
| `domain`, `domain_suffix`, `domain_keyword`, `domain_regex` | домены/строки |
| `ip_cidr` | IPv4/IPv6 CIDR |
| `port`, `port_range` | порт или диапазон `1000:2000` |
| `geosite`, `geoip` | коды наборов, например `ru`, `category-ads-all`, `cn` |
| `process_name`, `process_path` | имя/путь процесса |

`action`: `proxy` (через группу), `direct`, `block`.

Провайдеры `geosite`/`geoip` грузятся Mihomo из
`https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/...`
в `/etc/vpn-tun/mihomo/rules/*.mrs`. При первом запуске и раз в сутки.
Если на сервере нет доступа к `raw.githubusercontent.com`, положите нужные
`.mrs` в этот каталог заранее или отключите соответствующие правила.

Правила строятся в порядке:

1. `IP-CIDR` прямых адресов серверов узлов (чтобы Mihomo не зацикливался);
2. `DOMAIN` прямых доменов узлов;
3. приватные сети (`bypass_private`);
4. ваши правила из `routes.json` по порядку;
5. RU direct (`bypass_ru`);
6. `MATCH,<default_outbound>`.

## `settings.json`

```json
{
  "auto_interval": 300,
  "auto_tolerance": 50,
  "auto_apply": true
}
```

| Поле | Описание |
|---|---|
| `auto_interval` | интервал url-test в секундах (группа `auto`, в панели — минуты) |
| `auto_tolerance` | допуск при переключении узлов (мс) |
| `auto_apply` | автоматически применять обновления подписок |

## `cities.json`

Если имя узла — просто IP или не содержит города, можно задать карту вручную:

```json
{
  "203.0.113.10": "Париж",
  "198.51.100.20": "Берлин"
}
```

Файл необязателен, в репозиторий не входит.

## Что генерируется в `config.yaml`

- `log-level: warning`, `ipv6: true`, `mode: rule`, `routing-mark: 123456`;
- `external-controller: 127.0.0.1:9090` и секрет из `clash-secret`;
- `tun`: `enable: true`, `device: tun0`, `stack: gvisor`, `mtu: 1500`,
  `auto-route: true`, `auto-detect-interface: true`,
  `dns-hijack: [any:53]`;
- `dns`: `enable`, `ipv6: true`, `enhanced-mode: redir-host`,
  `listen: 127.0.0.1:1053`, `default-nameserver` и `proxy-server-nameserver`
  (`77.88.8.8`), `nameserver: https://1.1.1.1/dns-query#proxy`,
  `nameserver-policy` для RU-доменов и `rule-set:geosite-ru`;
- `sniffer`: HTTP/TLS/QUIC с `force-dns-mapping` и `parse-pure-ip`;
- `proxies`: по одному на каждый включённый конфиг;
- `proxy-groups`: `proxy` (select, по умолчанию `auto`) и `auto` (url-test,
  `url: https://api.telegram.org`, интервал и `tolerance` из `settings.json`,
  `lazy: false`);
- `rules` и `rule-providers`;
- `profile.store-selected: true` — выбранный вручную узел сохраняется между
  перезапусками.

Отдельного `mixed-port` нет: панель и Mihomo работают только с TUN.

Путь к бинарнику Mihomo при проверке конфига берётся из `VPN_TUN_MIHOMO`
(по умолчанию `/usr/local/bin/mihomo`).
