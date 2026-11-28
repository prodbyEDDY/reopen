# Reopen — Инженерные решения (DECISIONS.md)

## D-001: Лицензия проекта — GPL-3.0-only
- **Контекст:** Reopen интегрирует внешние бинарники `sing-box` (GPL-3.0), `zapret2 / winws2` (MIT) + `WinDivert` (dual LGPLv3/GPLv2) + `cygwin1.dll` (LGPLv3+) + `wintun` (GPLv2) + UI-зависимости (`Tauri` MIT/Apache-2.0, `React` MIT, `lucide-react` ISC, `Inter` OFL-1.1, `JetBrains Mono` OFL-1.1).
- **Решение:** Лицензия самого репозитория Reopen — **GPL-3.0-only**, как рекомендовано в разделе 13 ТЗ. Полный перечень и тексты лицензий — в `docs/THIRD_PARTY_NOTICES.md`.

## D-002: Локальные шрифты через `@fontsource`
- **Контекст:** Раздел 3.1 требует `Inter` и `JetBrains Mono` локально в бандле без запросов к Google Fonts в рантайме (критично при блокировках и в оффлайн-состоянии).
- **Решение:** Используем `@fontsource/inter` (веса 400, 500, 600, latin + cyrillic) и `@fontsource/jetbrains-mono` (400, 500, 600). Vite копирует `.woff2` в локальный бандл WebView2.

## D-003: Стек IPC UI ↔ `ReopenService`
- **Контекст:** Раздел 3.2–3.4 требует Windows Named Pipe `\\.\pipe\reopen` с SDDL ACL (SYSTEM + Administrators + SID интерактивного пользователя) и JSON-RPC 2.0 с потоковой подпиской на события.
- **Решение:** Длина-префиксный или NDJSON (перевод строки `\n`, лимит кадра 256 КБ) протокол поверх `\\.\pipe\reopen` на `tokio::net::windows::named_pipe`. Каждое соединение валидируется на уровне ACL ядра Windows; сервер принимает только строго типизированный enum `RpcRequest` (`reopen-ipc`), исключая произвольные команды/пути. В dev-режиме без установленной службы Tauri-бэкенд аккуратно отображает состояние «Служба не отвечает» (экран 15) и поддерживает локальный mock-режим только при явной переменной окружения `REOPEN_MOCK_IPC=1` для UI-разработки и тестов.

## D-004: Безопасность аргументов `winws2` и `sing-box`
- **Контекст:** Служба работает от `LocalSystem`, поэтому любая передача произвольных флагов — уязвимость LPE.
- **Решение:** `reopen-core` формирует аргументы `winws2` исключительно из структурированных структур `StrategySpec` из подписанного каталога (`catalogs/strategies.json`), а перед запуском `reopen-service` прогоняет весь `Vec<String>` через независимый `validate_winws2_args()` (allowlist флагов, строгие regex на значения, запрет `..` и путей вне `%ProgramFiles%\Reopen` / `%ProgramData%\Reopen\hostlists`).

## D-005: Поддержка подписок VPN (User-Agent и форматы)
- **Контекст:** Панели Marzban, Remnawave, 3x-ui и Hiddify отдают разные форматы в зависимости от `User-Agent` (и HTML-страницу, если `Accept` содержит `text/html`).
- **Решение:** При импорте подписки по URL клиент шлёт `Accept: */*` и перебирает `User-Agent` в проверенном порядке: `v2rayNG/1.8.16` (чистый Base64 URI list на Marzban/Remnawave без Xray JSON) → `ClashMetaForAndroid/2.11.0` (Clash/Mihomo YAML) → `SFI/1.14.6` (sing-box JSON) → `Reopen/1.0`. Парсер автоматически распознаёт формат тела: sing-box JSON → Clash YAML (`proxies:`) → plain URI list → base64 URI list. Заголовки `subscription-userinfo`, `profile-update-interval`, `profile-title` (в т.ч. `base64:`) разбираются, а секреты шифруются через Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`).

## D-006: Совместная работа WinDivert (`winws2`) и wintun (`sing-box v1.14.6`)
- **Контекст:** Раздел 7.5 требует одновременной работы Обхода и VPN без зацикливания трафика и конфликтов DNS.
- **Решение:** При одновременном включении `Обход + VPN`:
  1. `sing-box v1.14.6` поднимает TUN (`wintun` 0.14.1, встроенный внутрь `sing-box.exe`, `stack: "mixed"`, `auto_route: true`, `strict_route: true`, `dns_mode: "hijack"`) и берёт на себя DNS (`dns-direct` без `"detour": "direct"` для прямых/обходных доменов, `dns-proxy` с `"detour": "proxy"` для VPN-доменов); адаптерный DNS откатывается из снимка.
  2. `winws2` получает `--wf-raw-filter="ifIdx != <WINTUN_IFIDX> and ..."` + `--ipset-exclude-ip=<VPN_IPS>`, полностью исключая виртуальный адаптер Wintun и IP VPN-серверов на уровне ядра WinDivert.
  3. `enforce_mutual_domain_exclusion()` гарантирует, что ни один домен не попадает одновременно в `--hostlist` `winws2` и в `reopen-vpn-domains` `sing-box`.
  4. **План Б** (если живая проверка покажет деградацию Kyber-стратегий `winws2` поверх `sing-box direct`): переключить режим «Только заблокированное» на `route_address` + FakeIP (`198.18.0.0/15`), чтобы трафик «Обхода» вообще не заходил в Wintun. Статус живой проверки связки `winws2 + sing-box`: **«не проверено»** (требуется тестовая VPN-ссылка и права администратора).

## D-008: Измерение URL-пинга серверов без `clash_api` и постоянных портов
- **Контекст:** Раздел 7.1 запрещает включать `clash_api` и открывать постоянный `mixed`-порт, а раздел 7.3 требует измерять задержку серверов URL-тестом через сам прокси (не ICMP).
- **Решение:** Для замера задержки используется эфемерный zero-TUN процесс `sing-box` с локальным `socks` inbound `127.0.0.1:<ephemeral_port>` и маршрутизацией по `auth_user = <server_id>` (`generate_ephemeral_probe_config`). Процесс запускается только на момент замера (4–5 с) и немедленно завершается.

## D-009: Лицензирование сторонних бинарников (`sing-box`, `wintun`, `cygwin1.dll`)
- **Контекст:** Аудит лицензий в `docs/research/vpn-singbox.md`.
- **Решение:** `Reopen` лицензирован под `GPL-3.0-only`, запускает неизменённые `sing-box.exe` и `winws2.exe` как отдельные дочерние процессы, соблюдает Section 7 Additional Term (`sing-box` не используется в брендинге/аффилиации), документирует встроенный `wintun.dll` (`WireGuard LLC Prebuilt Binaries License`) и `cygwin1.dll` (`LGPL-3.0+` + ссылка на исходники) в `docs/THIRD_PARTY_NOTICES.md`. Лицензии `.srs` rule-sets (`SagerNet/sing-geosite`, `SagerNet/sing-geoip`) помечены «не проверено» до предрелизной проверки.

## D-007: Режим безопасной разработки на машине пользователя
- **Контекст:** Пользователь запретил менять системные настройки сети, DNS, службы, драйверы и Defender во время разработки.
- **Решение:** Все операции с правами администратора вынесены в готовые скрипты `scripts/install-service.ps1`, `scripts/uninstall-service.ps1`, `scripts/dev-run-steam-check.ps1` и не запускаются автоматически. Все логические, сетевые, парсинговые и security-модули покрыты автоматическими юнит- и интеграционными тестами с моками и фикстурами.
