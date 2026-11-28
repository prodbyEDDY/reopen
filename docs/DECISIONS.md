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
- **Контекст:** Панели Marzban, Remnawave, 3x-ui и Hiddify отдают разные форматы в зависимости от `User-Agent`.
- **Решение:** При импорте подписки по URL клиент пробует запрос с `User-Agent: sing-box/1.11 Reopen/0.1` (для получения нативного sing-box JSON / VLESS Reality), при неудаче или неподдерживаемом теле — fallback на `clash-verge/v2.0` (Clash YAML) и `v2rayN/7.0` (base64 URI-список). Парсер автоматически распознаёт формат тела: sing-box JSON → Clash YAML (`proxies:`) → raw URI list → base64 URI list. Заголовки `subscription-userinfo`, `profile-update-interval`, `profile-title` (в т.ч. `base64:`) разбираются и сохраняются, а секреты шифруются через Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE` со строгим ACL `%ProgramData%\Reopen`).

## D-006: Совместная работа WinDivert (`winws2`) и wintun (`sing-box`)
- **Контекст:** Раздел 7.5 требует одновременной работы Обхода и VPN без зацикливания трафика и конфликтов DNS.
- **Решение:** При одновременном включении `Обход + VPN`:
  1. `sing-box` поднимает TUN (`wintun`, `stack: "system"`, `auto_route: true`, `strict_route: true`) и берёт на себя DNS (`hijack-dns`: DoH через `direct` для прямых/обходных доменов и через `proxy` для VPN-доменов); адаптерный DNS откатывается из снимка.
  2. `winws2` получает фильтр, исключающий IP активного VPN-сервера (и работает строго по `--hostlist` сервисов с маршрутом `bypass`, которые в правилах `sing-box` идут в `direct`). Один домен никогда не попадает одновременно в `hostlist` и в VPN `route.rules`.
  3. Выявлено по документации (подлежит живой проверке пользователем при наличии тестовой VPN-ссылки — пометка «требует живой проверки»).

## D-007: Режим безопасной разработки на машине пользователя
- **Контекст:** Пользователь запретил менять системные настройки сети, DNS, службы, драйверы и Defender во время разработки.
- **Решение:** Все операции с правами администратора вынесены в готовые скрипты `scripts/install-service.ps1`, `scripts/uninstall-service.ps1`, `scripts/dev-run-steam-check.ps1` и не запускаются автоматически. Все логические, сетевые, парсинговые и security-модули покрыты автоматическими юнит- и интеграционными тестами с моками и фикстурами.
