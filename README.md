# MiHomo VPN TUN Panel

Веб-панель и набор скриптов для управления VPN-туннелем на Linux-сервере.
Трафик поднимает ядро [Mihomo](https://github.com/MetaCubeX/mihomo) (Clash.Meta)
в режиме TUN, а панель управляет подписками, узлами, маршрутизацией, DNS,
пользователями и перезапуском туннеля.

> Проект не связан с MetaCubeX и не распространяет бинарники Mihomo.
> Установщик скачивает Mihomo с официальных GitHub Releases.

## Скриншоты

Скриншоты сделаны на демо-стенде с вымышленными данными: адреса из
документационных диапазонов (RFC 5737), подписки на `example.com`, узлы
Paris / Berlin / Tokyo. Тёмная тема, палитра «Графит».

![Обзор](docs/screenshots/overview.png)

| | |
| --- | --- |
| ![Соединения](docs/screenshots/connections.png) | ![Конфиги](docs/screenshots/configs.png) |
| ![Подписки](docs/screenshots/subscriptions.png) | ![Маршруты](docs/screenshots/routes.png) |
| ![Пользователи](docs/screenshots/users.png) | ![Оформление](docs/screenshots/appearance.png) |
| ![Система](docs/screenshots/system.png) | ![Логи](docs/screenshots/logs.png) |
| ![Вход](docs/screenshots/login.png) | |

## Возможности

- **Протоколы VLESS / REALITY**: TCP, gRPC, XHTTP, WebSocket, HTTP/2,
  HTTPUpgrade. Разбор `vless://` ссылок и подписок (обычный или base64 список).
- **TUN**: стек `gvisor`, `auto-route`, `auto-detect-interface`, MTU 1500,
  `dns-hijack`, отдельный `routing-mark` (не конфликтует с таблицей 2022).
- **Маршрутизация**: RU-домены и RU-IP напрямую, приватные сети напрямую,
  остальное через выбранный узел; собственные правила (домены, суффиксы,
  регулярки, IP/CIDR, порты, процессы) и `rule-providers` `.mrs`.
- **DNS**: локальный DNS для RU-доменов и DoH через прокси для остальных,
  `redir-host`.
- **Группы**: `proxy` (select) и `auto` (url-test), переключение вручную
  или автоподбор узла с минимальной задержкой.
- **Панель**: обзор с трафиком и внешним IP, соединения, подписки, конфиги,
  маршруты, пользователи, система, логи, оформление (темы, палитры, шрифты,
  плотность).
- **Пользователи**: роли `admin` / `viewer`, смена пароля, пароли хранятся
  только как солёные хеши scrypt (PBKDF2-SHA256 — fallback/совместимость),
  аудит-лог, ограничение попыток входа, HttpOnly/Secure/SameSite cookie, CSP.
- **Пинг**: задержка через прокси (Clash delay) и сетевой RTT до узла
  (TCP-хендшейк в обход туннеля, с ICMP-fallback), обновляется таймером.
- **Автообновление подписок** и авто-применение конфига (настраивается).
- **Безопасное применение**: новый `config.yaml` проверяется `mihomo -t`
  до замены; при ошибке старый конфиг остаётся в силе.

## Требования

| Что | Зачем |
|---|---|
| Linux с systemd (Debian 12 / Ubuntu 22.04+ проверялись) | сервисы |
| root | TUN, `ip rule`, systemd, `/etc/vpn-tun` |
| Mihomo **v1.19.x** с `with_gvisor` | ядро туннеля |
| Python 3.10+ и PyYAML | `gen.py`, `webui.py`, `rtt.py` |
| `openssl`, `curl`, `iproute2`, `gzip` | сертификат, установка, сеть |
| Ядро с поддержкой TUN и модулем `tun` | интерфейс `tun0` |
| Исходящий HTTPS к GitHub | Mihomo, `meta-rules-dat`, подписки |

Панель умеет работать только с **VLESS** ссылками; другие протоколы
(VMess, Trojan, Shadowsocks) сейчас не поддерживаются и помечаются как
несовместимые.

## Быстрый старт

```bash
git clone https://github.com/exiw1z/vpn-tun-panel.git
cd vpn-tun-panel
sudo ./install.sh
```

Установщик:

1. поставит системные пакеты и PyYAML;
2. скачает Mihomo `v1.19.35` (версию можно переопределить `MIHOMO_VERSION=v1.19.35`);
3. скопирует приложение в `/etc/vpn-tun`;
4. создаст самоподписанный TLS-сертификат в `/etc/vpn-tun/certs`;
5. установит и запустит `vpn-tun-web`, таймер `vpn-rtt.timer`;
6. спросит и создаст администратора `admin` (пароль вводится скрыто дважды,
   в `/etc/vpn-tun/users.json` сохраняется только солёный хеш).

После установки откройте `https://<IP-сервера>:60001/`, войдите как `admin` с
паролем, заданным при установке, добавьте подписку или отдельные `vless://`
ссылки и нажмите «Применить».
Затем включите автозапуск туннеля:

```bash
sudo systemctl enable vpn-tun
```

Подробная пошаговая инструкция, включая ручную установку без скрипта:
**[docs/SETUP.md](docs/SETUP.md)**.

## Обновление

```bash
cd vpn-tun-panel
git pull
sudo ./install.sh
```

Установщик обновит код в `/etc/vpn-tun` и перезапустит `vpn-tun-web`, не
трогая `subscriptions.json`, `users.json`, `config.yaml`, `routes.json`,
`settings.json` и секреты. Если обновился `gen.py`, после обновления нажмите
«Применить» в панели.

## Как это устроено

```
           ┌──────────────────────── сервер ────────────────────────┐
 браузер   │  vpn-tun-web (Python, HTTPS :60001)                    │
 ────────▶│    ├─ /api/*  → webui.py                                │
           │    ├─ static/, templates/                              │
           │    └─ gen.py → config.yaml (YAML Mihomo)               │
           │                 │ проверка `mihomo -t`                 │
           │                 ▼                                      │
 внешний   │  vpn-tun.service → mihomo -d /etc/vpn-tun/mihomo       │
 трафик    │       ├─ TUN tun0 (198.18.0.1/30), stack gvisor        │
◀───────▶ │       ├─ Clash API 127.0.0.1:9090 (секрет из файла)    │
           │       ├─ DNS 127.0.0.1:1053                            │
           │       └─ группы proxy (select) / auto (url-test)       │
           │                                                        │
           │  vpn-rtt.timer (раз в 60 с) → rtt.py → rtt.json        │
           └────────────────────────────────────────────────────────┘
```

Ключевые файлы в `/etc/vpn-tun`:

| Файл | Назначение | Секрет |
|---|---|---|
| `gen.py` | собирает `config.yaml` для Mihomo | нет |
| `libvpn.py` | подписки, парсинг `vless://`, состояние | нет |
| `webui.py` | HTTP API и отдача панели | нет |
| `rtt.py` | измерение RTT до узлов | нет |
| `config.yaml` | сгенерированный конфиг Mihomo | **да** |
| `subscriptions.json` | URL подписок | **да** |
| `applied.json`, `configs.json` | снимок применённого состояния | **да** |
| `users.json`, `clash-secret`, `webhook`-подобные файлы | доступы | **да** |
| `routes.json`, `settings.json` | маршрутизация и настройки | нет |
| `cities.json` | необязательная карта IP → город | нет |

## Структура репозитория

```
app/                 код и статика (копируется в /etc/vpn-tun)
  gen.py libvpn.py webui.py rtt.py
  static/            CSS, JS, шрифты, флаги
  templates/         panel.html, login.html
systemd/             юниты vpn-tun, vpn-tun-web, vpn-rtt
examples/            примеры routes.json, settings.json, cities.json
docs/                подробная документация
install.sh           установка «в одну команду»
uninstall.sh         удаление
```

## Документация

- [docs/SETUP.md](docs/SETUP.md) — установка вручную и через скрипт, первый запуск,
  проверка, обновление, удаление.
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) — подписки и ссылки, маршрутизация,
  DNS, `routes.json`, переменные окружения, параметры Mihomo.
- [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) — диагностика REALITY, gRPC,
  XHTTP, TUN, прав и типовые ошибки.
- [docs/SECURITY.md](docs/SECURITY.md) — модель доступа, секреты, фаервол,
  ротация паролей и рекомендации.

## Безопасность

- Не коммитьте `/etc/vpn-tun` и файлы состояния: `.gitignore` уже исключает их.
- Панель слушает `0.0.0.0:60001` с TLS. Самоподписанный сертификат вызывает
  предупреждение браузера — для публичного доступа поставьте нормальный
  сертификат (например, Let's Encrypt) или закройте доступ через VPN/фаервол.
- Clash API слушает только `127.0.0.1:9090`, пароль лежит в
  `/etc/vpn-tun/clash-secret` (права 600).
- Пароли пользователей хранятся в `/etc/vpn-tun/users.json` (права 600) только
  в виде солёных хешей; открытый пароль администратора нигде не сохраняется.
- Ограничьте порт `60001/tcp` в фаерволе (UFW/nftables) доверенными адресами.

Подробнее — [docs/SECURITY.md](docs/SECURITY.md).

## Contributors

- [@exiw1z](https://github.com/exiw1z) — автор и сопровождающий проекта.

## Лицензия

Код проекта распространяется по лицензии [MIT](LICENSE).
Сторонние компоненты (Mihomo, `meta-rules-dat`, шрифты, флаги) описаны в
[THIRD-PARTY.md](THIRD-PARTY.md).

Проект предоставляется «как есть», без гарантий. Ответственность за соблюдение
законодательства вашей страны и правил провайдера при использовании VPN лежит
на пользователе.
