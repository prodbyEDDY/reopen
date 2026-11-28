# Reopen — Журнал прогресса (PROGRESS.md)

## Этап 0 — Разведка и доработка дизайна в Pencil (2026-11-28)
- Выгружены все базовые экраны (`00`–`08b`) из `zapret.pen` (scale 2x PNG) в `docs/design/` и зафиксированы все токены в `docs/research/design-handoff.md`.
- Дорисованы все недостающие состояния из раздела 8.3 (`09`–`21`, включая первый запуск VN/VNPT, новую сеть + обновление, игровой режим, белые списки, конфликт WARP/VPN, нет интернета, службу, антивирус, большой каталог 60+, ошибку Happ/истёкшую подписку и EN-версии `01`, `05`, `08`) и экспортированы в `docs/design/`.
- Проведены параллельные исследования: `docs/research/strategies.md` (45 стратегий `winws2`, allowlist, SHA-256), `docs/research/vpn-singbox.md` (`sing-box v1.14.6`, TUN/wintun, URI/подписки, лицензии), `docs/research/catalog-ru.md` (100 подтверждённых сервисов РФ), `docs/research/catalog-vn.md` (Вьетнам).

## Этап 1 — Каркас: монорепо, Tauri 2 + React, токены, шрифты, i18n, трей (2026-11-28)
- Создано монорепо `C:\reopen` (`Cargo.toml` workspace: `reopen-ipc`, `reopen-core`, `reopen-service`, `reopen-desktop`; `pnpm` workspace: `apps/desktop`).
- Перенесены 1:1 CSS-токены из Pencil (`apps/desktop/src/styles/tokens.css`), локальные шрифты Inter и JetBrains Mono (`@fontsource`), сайдбар, кастомный Windows titlebar, хоткеи `Ctrl+1..5` / `Ctrl+Enter`, RU+EN локализация (`locales/ru.json`, `locales/en.json`, 224 ключа, проверка `scripts/check-i18n.mjs`), `AsciiCanvas` (Bayer 8×8, ≤24 fps, пауза при скрытом окне, `prefers-reduced-motion`).
- Реализованы все экраны по дизайнам и системный трей с мини-окном `360×480`.
- Добавлены `catalogs/strategies.json` (45 структурированных стратегий), `resources/checksums.json`, `resources/fetch.ps1`, admin-скрипты `scripts/install-service.ps1` / `scripts/uninstall-service.ps1`, `LICENSE` (GPL-3.0), `docs/PRIVACY.md`, `docs/THIRD_PARTY_NOTICES.md`, `docs/DECISIONS.md`.
- Проверки: `pnpm i18n:check` (OK, 224 ключа), `pnpm lint:ui` (0 ошибок), `pnpm test:ui` (3/3 OK), `pnpm build:ui` (OK), `cargo test --workspace` (4/4 OK).

## Этап 2 — Служба Windows, защищённый именованный канал (ACL), DPAPI и маскировка логов (2026-11-28)
- Реализован `crates/reopen-service`: служба `ReopenService` (`windows-service` + `--console` для локальной отладки), асинхронный JSON-RPC сервер на `\\.\pipe\reopen` с жёстким лимитом кадра `256 КБ` и потоковой подпиской `SubscribeEvents`.
- В `acl.rs` реализована генерация защищённого SDDL (`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;<OWNER_SID>)`) с отсечением `Everyone`/`Users`/инъекций SID и проверкой через Win32 `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
- В `dpapi.rs` реализовано шифрование секретов VPN через Windows DPAPI (`CryptProtectData`/`CryptUnprotectData`).
- В `reopen-core` добавлены: строгий валидатор доменов (`domain.rs`, IDN → punycode, защита от инъекций), маскировка секретов в логах (`redact.rs`), проверка SHA-256 бинарников и Ed25519-подписей каталогов (`integrity.rs`).
- Проверки: `cargo test --workspace` — все юнит- и негативные тесты безопасности пройдены.

## Этап 3 — Обход (`winws2`), строгий allowlist аргументов и Безопасный DNS (IPv4 + IPv6) (2026-11-28)
- Реализован `crates/reopen-core/src/strategy.rs`: загрузка всех 45 структурированных стратегий из `catalogs/strategies.json`, компиляция multi-profile аргументов `winws2.exe` (`--new`, `--hostlist`, `--ipset-exclude-ip`, `--wf-raw-filter` для изоляции Wintun/VPN и параллельных воркеров скана) и независимый валидатор allowlist (`validate_winws2_args`, блокирующий `luaexec`, `fool`, inline `--lua-init`, `--wf-raw`, `--wf-save`, path traversal).
- Реализован `crates/reopen-core/src/dns.rs`: атомарные снимки настроек DNS активных адаптеров (IPv4 + IPv6, DHCP/static), применение `1.1.1.1`/`8.8.8.8` + IPv6 + Win11 DoH, откат и восстановление после аварийного завершения службы.
- Подготовлен ручной скрипт сквозной проверки на Steam во Вьетнаме `scripts/dev-steam-check.ps1` (без изменения сетевых настроек этой машины).
- Проверки: `cargo test --workspace` — все 45 стратегий компилируются и проходят allowlist, негативные security-тесты и тесты DNS-восстановления пройдены.

## Этап 4 — Сканер, классификатор, параллельная изоляция, профили сетей и событийный мост (2026-11-28)
- Реализован `crates/reopen-core/src/scanner.rs`: детектор конфликтующих VPN/обходчиков (`warp-svc.exe`, `goodbyedpi.exe`, `winws.exe`, `openvpn.exe`, `wireguard.exe` и др.), 7-сигнальный классификатор (`dns`, `dpi_sni`, `ip_block`, `freeze` 16 КБ, `throttle` с защитой по контрольному хосту от аварий подводных кабелей, `geo_block`, `whitelist_only`), двойная верификация классического TLS 1.2/1.3 + Chrome/Kyber ML-KEM (≥128 КБ × 2 раза подряд), ранжирование стратегий и планировщик непересекающихся батчей по IP (`schedule_disjoint_batches`).
- Реализован `crates/reopen-core/src/profiles.rs`: детерминированный SHA-256 профиль сети (`hash(MAC|SSID)`), приоритет выбора страны (ручной выбор → страна сети → регион Windows → локаль), атомарное сохранение профилей.
- Реализован `crates/reopen-core/src/probe.rs`: асинхронные read-only пробы (JSON DoH `1.1.1.1`/`8.8.8.8`, TCP connect, QUIC v1 Initial UDP 443, потоковый HTTP GET ≥128 КБ с детекцией 16 КБ-заморозки и геоблока, определение провайдера/ASN/страны с безопасным фоллбэком, профили TLS 1.2 / TLS 1.3 / Kyber ML-KEM).
- В `reopen-service` и `apps/desktop` (Rust + React) подключена отменяемая оркестрация `StartScan`/`CancelScan` и живая потоковая подписка `SubscribeEvents` по именованному каналу (нулевой polling в UI).
- Проверки: `cargo test --workspace` (32/32 теста, включая локальные HTTP-моки 16 КБ freeze/геоблок/ISP и поток событий скана), `pnpm i18n:check`, `pnpm lint:ui`, `pnpm test:ui`, `pnpm build:ui` — всё зелёное.

## Этап 5 — Полный каталог сервисов РФ (100) + Вьетнам (54), JSON-схемы и экран «Сервисы» (2026-11-28)
- Смержены проверенные исследовательские каталоги `docs/research/catalog-ru.md` (100 сервисов РФ) и `docs/research/catalog-vn.md` (54 сервиса Вьетнама; 12 пересечений) в единый `catalogs/services.json` (**142 уникальных сервиса**, 18 `infraGroups`, 10 категорий, RU+EN названия, источники и даты у каждого).
- Добавлены JSON-схемы `catalogs/services.schema.json` и `catalogs/strategies.schema.json`.
- Реализован `crates/reopen-core/src/catalog.rs` с компиляционной проверкой инвариантов (уникальные ID, валидные домены, HTTPS `testEndpoints`, 50–100 сервисов на страну, топ-6 `pinRank` для RU и VN, группировка `infraGroup`).
- В `ServiceIcon.tsx` добавлен маппинг всех 65 Lucide-иконок каталога (без сторонних логотипов); `reopen-service` и `useAppStore` гидрируют каталог и синхронизируют закреплённые сервисы/маршруты при переключении страны (`country_override`).
- Проверки: `cargo test --workspace`, `pnpm i18n:check`, `pnpm lint:ui`, `pnpm test:ui`, `pnpm build:ui` — всё зелёное.

## Этап 6 — VPN: парсеры, подписки, генератор `sing-box v1.14.6` и DPAPI-хранилище (2026-11-28)
- Реализован `crates/reopen-core/src/vpn_parser.rs`: полная поддержка `vless://` (Reality, `flow`, ws early-data, явный отказ `xhttp`/`splithttp`), `vmess://` (V2RayN base64 JSON со строковыми и числовыми `port`/`aid`), `trojan://` (IPv6, TLS/Reality), `ss://` (SIP002, SIP022 SS-2022, legacy full-base64, SIP003 plugins), `hysteria2://`/`hy2://` (port hopping `mport` → `server_ports`, `salamander`/`gecko`, предупреждение `pinSHA256`), `tuic://`, `wireguard://`, `happ://crypt*` (дружелюбная ошибка) и `reopen://import?url=…`.
- Реализована автодетекция подписок (sing-box JSON → Clash/Mihomo YAML → plain URI → base64 URI), парсер заголовков (`subscription-userinfo`, `profile-update-interval`, `profile-title` с `base64:`) и ротация `User-Agent` для Marzban/Remnawave (`v2rayNG/1.8.16` → `ClashMetaForAndroid/2.11.0` → `SFI/1.14.6` → `Reopen/1.0`).
- Реализован `crates/reopen-core/src/singbox.rs`: генерация строго актуального `sing-box v1.14.6` JSON без устаревших полей (`geoip`/`geosite`/`inet4_address`/`independent_cache`/`download_detour`/`"detour":"direct"`/`clash_api`), режим A («Только заблокированное»), режим B («Весь трафик» + `ruDirect`), `urltest` («Авто»), `wireguard` в `endpoints[]`, эфемерный zero-TUN SOCKS5-пробник пинга и взаимное исключение доменов (`enforce_mutual_domain_exclusion`).
- В `reopen-service` подключено шифрование VPN-секретов через Windows DPAPI (`ImportVpn`, `RefreshSubscription`, `SelectServer`, `ResetAll`) с гарантией отсутствия утечек в `SystemStatus` и логах.
- Проверки: `cargo test --workspace` (все парсеры, фикстуры IPv6/Unicode/Happ/UA-ротации, JSON-ассерты `sing-box v1.14.6`, DPAPI-хранилище без утечек), `pnpm check`, `pnpm build:ui` — всё зелёное. Живой тест `winws2 + sing-box` с реальной VPN-ссылкой помечен «не проверено» (требуется тестовая ссылка и права администратора).

## Этап 7 — Супервизор (Job Objects), игровой режим, автопроверка, диагностика ZIP и сброс (2026-11-28)
- Реализован `crates/reopen-core/src/diagnostics.rs`: экспорт реального `reopen-diagnostics-<timestamp>.zip` (`manifest.json`, `status.json`, `service.log`) с глубокой маскировкой всех VPN-секретов, хостов, названий подписок и пользовательских доменов (покрыто негативным grep-тестом по всему распакованному архиву).
- Реализован `crates/reopen-service/src/supervisor.rs`:
  - Win32 Job Objects (`ChildJobObject` с `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) — автоматическое завершение дочерних `winws2.exe`/`sing-box.exe` при падении службы;
  - read-only перечисление процессов Windows (`CreateToolhelp32Snapshot`) для игрового режима (античиты Vanguard, FACEIT AC, EAC, BattlEye) и обнаружения конфликтов (WARP, OpenVPN, GoodbyeDPI и др.);
  - `RestartBackoff` (`1с, 5с, 30с`, максимум 3 перезапуска → статус ошибки);
  - `AutoCheckTracker` (2 неудачи подряд → фоновый пересбор стратегии + тихое уведомление);
  - `preflight_winws2_spawn` (SHA-256 проверка всех файлов `winws2/` + allowlist флагов) и `detect_missing_binaries` (экран 16 антивируса).
- В `SettingsScreen.tsx` добавлен раскрывающийся блок «Лицензии открытого ПО» (`THIRD_PARTY_NOTICES`), а `ExportDiagnostics` в `reopen-service` подключён к генератору ZIP.
- Проверки: `cargo test --workspace` (включая живой Win32 `ChildJobObject`, ToolHelp32 и grep-тест по ZIP), `pnpm i18n:check`, `pnpm lint:ui`, `pnpm test:ui`, `pnpm build:ui` — всё зелёное.

## Этап 8 и 9 — Сервер анонимной статистики, мультизеркальный обновлятор (Ed25519), CI, NSIS и гайд бета-теста РФ (2026-11-28)
- Создан `server/` (`src/index.mjs`, `src/server.test.mjs`, `Dockerfile`, `docker-compose.yml`): `POST /v1/report`, `GET /v1/top`, `GET /v1/health`, белый список стратегий из `catalogs/strategies.json`, порог ≥3 независимых подтверждений, rate limit, нулевое сохранение IP-адресов.
- Созданы `scripts/sign-catalog.mjs` (Ed25519 `keygen`/`sign`/`verify`) и `crates/reopen-core/src/updater.rs` (мультизеркальное обновление каталогов с обязательной проверкой Ed25519 и автоматическим фоллбэком при подмене/блокировке зеркала).
- Обновлены NSIS-хуки `apps/desktop/src-tauri/nsis/hooks.nsh` (ACL `%ProgramData%\Reopen`, `owner.sid`, чистая деинсталляция службы, WinDivert и автозапуска) и создан CI `.github/workflows/ci.yml` (i18n, tsc, Vitest, Vite, Rust tests, clippy, server tests, сборка установщика + шаг code signing).
- Написаны двуязычный `README.md` (RU + EN, включая подачу ложных срабатываний в Microsoft Security Intelligence без отключения Defender, античиты, WARP) и `docs/BETA_TEST_RU.md` (пошаговая инструкция для бета-тестеров в РФ на домашнем и мобильном интернете).
- Проверки: `cargo test --workspace` (49 тестов), `node --test server/src/server.test.mjs`, `pnpm i18n:check`, `pnpm lint:ui`, `pnpm test:ui`, `pnpm build:ui` — всё зелёное.

## Этап 10 — Полировка, визуальная сверка с Pencil, release-сборка и аудит DoD (2026-11-28)
- Выполнена живая визуальная сверка UI (RU и EN `960×640`, мини-окно трея `360×480`) в браузере с эталонными PNG из `docs/design/` (`01`, `02`, `03`, `06`, `08b`, `19`): 0 ошибок в консоли, точное совпадение палитры (`#08090A`, бело-зелёный акцент, ноль фиолетового, ноль точек статуса).
- По результатам визуальной сверки исправлены и повторно подтверждены 4 дефекта:
  1. Динамический пересчёт высоты виртуализированных строк (`virtualizer.measure()` + `measureElement`) на экране «Сервисы» — раскрытие «Подробнее» аккуратно сдвигает нижние строки без наложения.
  2. Перенос чипов категорий (`flexWrap: 'wrap'`, компактные отступы) — все 10 чипов помещаются в одну строку на `960×640` без горизонтального скроллбара.
  3. Снятие жёсткой ширины `118px` на имени сервиса (`minWidth: 118, maxWidth: 220`) — длинные названия вроде `Roblox (глобальный)` не обрезаются преждевременно.
  4. Сортировка 6 закреплённых сервисов на Главном и в трее по `pinRank` страны (`Steam` первый во Вьетнаме, `YouTube` первый в РФ).
- Подтверждено отсутствие запрещённого технического жаргона (`DPI`, `SNI`, `WinDivert`, `стратегия`) в пользовательских строках `locales/ru.json` и `locales/en.json`.
- Собраны оптимизированные release-бинарники `target/release/reopen-desktop.exe` и `target/release/reopen-service.exe` и прогнан полный финальный набор тестов (`cargo test --workspace`, `pnpm check`, `node --test server/src/server.test.mjs`, `pnpm build:ui`).
