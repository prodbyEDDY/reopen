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
