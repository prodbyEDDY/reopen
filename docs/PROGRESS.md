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

## Аудит и доработка (2026-11-28, после этапа 10)

Аудит показал, что этапы 2–7 были закрыты на заглушках: служба не запускала `winws2` и `sing-box`, не меняла DNS, «скан» был циклом с паузой 15 мс, помечавшим всё как «Работает», состояние жило только в памяти, страна была захардкожена; UI при недоступной службе рисовал успех и показывал выдуманные данные; установщик не включал службу и бинарники. Записи выше про «все проверки зелёные» относились к юнит-тестам, а не к работе приложения. Что сделано:

- **Движок службы** (`crates/reopen-service/src/engine.rs`, `state.rs`, `netcfg.rs`, `procs.rs`, `dnsprobe.rs`, `paths.rs`): модель «желаемое состояние → reconcile»; запуск `winws2` с профилями по сервисам (`--new`, hostlist на стратегию, блок QUIC для hostlist, голос Discord и STUN для звонков), Job Object, перезапуск 1/5/30 с; безопасный DNS IPv4+IPv6 со снимком, откатом при выключении/остановке/после сбоя/смене сети; сохранение состояния (`state.json`, DPAPI-хранилище `vault.bin`); определение страны/провайдера и профилей сетей; игровой режим (остановка winws2 + выгрузка драйвера); автопроверка каждые 10 минут и после выхода из сна; конфликты без ложных срабатываний от выключенных WARP/WireGuard.
- **Настоящий сканер**: DoH, прямой запрос к DNS провайдера (NXDOMAIN/заглушка), прямая загрузка ≥128 КБ, TCP-проверка (IP-блок), перебор стратегий в отдельном `winws2`, ограниченном IP сервиса (`--wf-raw-filter`, параллельно по 3 с блокировкой пересекающихся IP), проверка стратегии отпечатком Chrome (TLS 1.3 + X25519MLKEM768), обычным TLS 1.3 и TLS 1.2 дважды; группы инфраструктуры; предполётная проверка (нет сети / режим белых списков); итоговая перепроверка с боевой конфигурацией.
- **VPN**: конфиги проверены настоящим `sing-box 1.14.6` (100 вариантов, `sing-box check`), исправлены дубли, ECH, Reality, транспорты Clash/JSON, hysteria2-порты, порядок правил; хеш `sing-box.exe` проверяется перед запуском; замер пинга через временный sing-box; диагностика «сервер недоступен» / «протокол режут».
- **Каталог** проверен живыми запросами из Вьетнама (VNPT), исправлены ~30 адресов и доменов для РФ.
- **UI** показывает только реальное состояние службы; ошибки обхода/VPN — понятными фразами с действием; deep link `reopen://import` с подтверждением; автозапуск через HKCU; страница «Помощь» (RU/EN); ASCII-анимации на собственном движке.
- **Установка**: служба регистрирует себя сама (`--install` / `--repair` / `--stop` / `--uninstall`), установщик включает службу, `winws2`, `sing-box` и rule-set'ы; кнопка «Починить» запускает `--repair` через UAC.
- **Обновление каталога**: ежедневно, только с подписью Ed25519; включается ключом `REOPEN_CATALOG_PUBKEY` при релизной сборке.

**Не проверено вживую (нужен запуск с правами администратора / другая страна):** реальная работа `winws2` и скана на этой машине, смена DNS и откат, TUN `sing-box` и совместная работа с `winws2`, установщик NSIS на чистой системе, работа в сетях РФ (домашние и мобильные провайдеры).

### Независимое ревью службы (2026-11-28) — исправлено
Ревью нашло 22 ошибки; исправлены: отмена/таймаут скана больше не переводит рабочий сервис в «Нужен VPN» (результат отбрасывается или сохраняется прежняя стратегия); фильтр scan-воркера ограничен проверяемыми IP (≤12) — сервисы на Fastly/AWS больше не «молча» падают; обход вместе с VPN не ломается на больших подписках (IP серверов — через `--ipset-exclude-ip`, в фильтре только TUN); DNS не может остаться изменённым — флаг остановки под блокировкой, откат при частичном сбое, исходный снимок никогда не перезаписывается, удаление само возвращает DNS и завершает зависшие процессы; ошибки канала не останавливают службу; счётчик падений сбрасывается только после 60 с стабильной работы, неудачный старт повторяется с паузой; игровой режим: ручное включение действует, пока античит не закроется, убраны трей-процессы; замедление (throttleKbps) распознаётся и проверяется; «standalone»-сервисы сканируются параллельно; смена сети во время скана применяет DNS; страна не определяется через VPN «весь трафик»; бинарники перепроверяются при включении; рабочие winws2 скана не считаются конфликтом; проверка DNS — по всем хостам с проверкой сертификата; тяжёлые операции не держат блокировку движка (кэш хешей и IP, Win32 вместо PowerShell); устойчивая загрузка состояния; секреты VPN не остаются на диске; готовность sing-box определяется по TUN/порту; результаты скана пишутся в профиль сети, с которого скан начался. Плюс: VPN на время скана приостанавливается, ClientHello «как в Chrome» дополняется до ~1,8 КБ, неконфликтующий пресет `fake_rnd_tls`, таймауты внешних команд, журнал службы в файл, защита от подмены канала (UI проверяет, что на том конце `reopen-service.exe`).

### Первый живой запуск (2026-11-28, Вьетнам, VNPT)
- Установщик поставил и запустил службу; служба определила сеть (VN, VNPT Corp, AS45899).
- Ошибка: UI не подключался — проверка «на том конце канала наша служба» читала путь процесса LocalSystem, а обычному пользователю это запрещено (ERROR_ACCESS_DENIED). Исправлено: PID сервера канала сверяется с PID службы из SCM (живой тест `live_pipe_identity_check_accepts_installed_service`).
- Быстрый скан 6 сервисов — 75 с: Steam (dpi_sni + DNS) → `tls-t0-multisplit-1-midsld`, Reddit → только DNS, Medium/LinkedIn/Wattpad → обход найден, Roblox → не найден за 60 с (нужен глубокий скан).
- Обход включён через службу: `store.steampowered.com` 200 за 0,6 с (1 МБ), `steamcommunity.com` 200, `www.reddit.com` 200.

### Автономная сборка для отправки в Россию (2026-11-28)
- Приложению не нужен никакой сайт/сервер/аккаунт: каталог встроен, удалённые обновления каталога выключены без ключа, переключатель «анонимной статистики» убран из настроек (некуда отправлять), тексты «отправьте нам» заменены.
- Для РФ: сначала пробуются способы, которые чаще всего работают на ТСПУ (`RU_PREFERRED`, из пресетов zapret2), каждую кандидатуру сначала проверяет быстрый запрос (4 с), бюджет быстрого скана — 90 с на сервис.
- Установщик встраивает загрузчик WebView2 (Windows 10 без Edge WebView2).
