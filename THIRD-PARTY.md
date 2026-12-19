# Сторонние компоненты

Проект использует или распространяет следующие сторонние материалы.
Их лицензии не меняют лицензию самого проекта (MIT).

| Компонент | Где используется | Лицензия | Ссылка |
|---|---|---|---|
| **Mihomo (Clash.Meta)** | ядро туннеля; устанавливается отдельно из GitHub Releases | GPL-3.0 | https://github.com/MetaCubeX/mihomo |
| **meta-rules-dat** | `.mrs` наборы `geosite`/`geoip` (скачиваются Mihomo с GitHub) | см. репозиторий | https://github.com/MetaCubeX/meta-rules-dat |
| **flag-icons** | SVG-флаги `app/static/flags/*.svg` (`id="flag-icons-xx"`) | MIT | https://github.com/lipis/flag-icons |
| **Inter** | `app/static/fonts/inter-*.woff2` | SIL OFL 1.1 | https://rsms.me/inter/ |
| **JetBrains Mono** | `app/static/fonts/jetbrains-mono-*.woff2` | SIL OFL 1.1 | https://www.jetbrains.com/lp/mono/ |
| **Manrope** | `app/static/fonts/manrope-*.woff2` | SIL OFL 1.1 | https://github.com/sharanda/manrope |
| **IBM Plex Sans** | `app/static/fonts/plex-*.woff2` | SIL OFL 1.1 | https://github.com/IBM/plex |

Примечания:

- Бинарник Mihomo в репозиторий не входит. Если вы распространяете его вместе
  с проектом (архивом, Docker-образом и т.п.), соблюдайте условия GPL-3.0:
  предоставляйте исходный код и текст лицензии.
- Правила `.mrs` скачиваются во время работы Mihomo, а не хранятся в
  репозитории.
- Тексты лицензий SIL OFL 1.1 и MIT доступны по ссылкам выше; при публичном
  распространении шрифтов и флагов приложите их тексты и уведомления об
  авторских правах.
