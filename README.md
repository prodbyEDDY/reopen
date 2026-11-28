# Reopen

**Русский** | [English](#english)

---

## Русский

**Reopen** — настольное приложение для Windows 10/11 (x64), которое одной кнопкой возвращает доступ к заблокированным и замедленным сервисам.

- **Обход (главный режим, бесплатный):** локальный обход на базе `zapret2` (`winws2` + WinDivert) + Безопасный DNS (IPv4 и IPv6) только для доменов выбранных сервисов. Ваш IP не меняется, остальной трафик не затрагивается.
- **VPN (дополнительный режим):** импорт вашей собственной ссылки или подписки (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`, `tuic://`, `wireguard://`, подписки Marzban/Remnawave/Clash/sing-box). По умолчанию через VPN идут только сервисы с блокировкой по IP или геоблоком (либо весь трафик с прямым доступом к российским сайтам). Reopen не имеет собственных VPN-серверов и не продаёт VPN.
- **Языки:** русский и английский с первого запуска, автоматическое определение страны сети (Россия — 100 подтверждённых сервисов, Вьетнам — 54 подтверждённых сервиса) с ручным выбором.

### Архитектура

```text
reopen/
  apps/desktop/          # Оболочка Tauri 2 (Rust) + React/TypeScript/Zustand UI + трей 360×480
  crates/reopen-ipc/     # Строго типизированный JSON-RPC протокол (без произвольных команд)
  crates/reopen-core/    # Сканер, классификатор, 45 стратегий winws2, DNS-снимки, VPN-парсеры,
                         # генератор sing-box v1.14.6, валидатор каталогов, экспорт диагностики
  crates/reopen-service/ # Windows-служба ReopenService (LocalSystem), защищённый именованный
                         # канал \\.\pipe\reopen (SDDL ACL), DPAPI, Job Objects, игровой режим
  catalogs/              # services.json (RU + VN), strategies.json (45 стратегий), JSON-схемы
  resources/             # fetch.ps1 + checksums.json (бинарники проверяются по SHA-256 и не коммитятся)
  locales/               # ru.json, en.json (проверка паритета ключей в CI)
  server/                # Опциональный сервер анонимной статистики (Node 24 + Docker)
  scripts/               # Скрипты установки/удаления службы, подписи каталогов, dev-проверки Steam
  docs/                  # DECISIONS, PROGRESS, PRIVACY, THIRD_PARTY_NOTICES, BETA_TEST_RU, research/, design/
```

### Сборка из исходников (Windows 10/11 x64)

Требования: **Rust (stable MSVC)**, **Node.js 24+**, **pnpm 12+**, **WebView2 Runtime**.

```powershell
# 1. Установить зависимости UI
pnpm install

# 2. Запустить все проверки (i18n, TypeScript, Vitest, Rust тесты)
pnpm check
node --test server/src/server.test.mjs

# 3. Скачать зафиксированные бинарники (winws2 + sing-box v1.14.6 + .srs) с проверкой SHA-256
.\resources\fetch.ps1

# 4. Собрать release-бинарники и установщик NSIS
cargo build --release -p reopen-service
pnpm --filter @reopen/desktop tauri build --bundles nsis
```

### Установка и удаление службы (требуются права администратора)

Установщик NSIS всё делает сам: служба регистрирует себя командой `reopen-service.exe --install`
(папка данных с ACL по SID, автозапуск с задержкой, перезапуск при сбое) и удаляет себя командой
`--uninstall` (остановка → служба сама возвращает DNS и закрывает winws2/sing-box → удаление службы →
выгрузка WinDivert, если им больше никто не пользуется → удаление `%ProgramData%\Reopen`).
Кнопка «Починить» в приложении запускает `reopen-service.exe --repair` с запросом UAC.

Для разработки без установщика:
- `scripts\dev-run-service.cmd` — запустить службу в окне консоли (UAC), Ctrl+C — остановить с откатом DNS;
  `scripts\dev-rpc.ps1 -Watch` — смотреть события, `scripts\dev-rpc.ps1 '{"id":1,"method":"getStatus"}'` — запрос.
- `scripts\install-service.ps1` / `scripts\uninstall-service.ps1` (от администратора) — поставить/убрать службу
  в `Program Files\Reopen` из `target\release` + `resources\bin`.

### Частые проблемы и решения

#### 1. Windows Defender / SmartScreen (ложное срабатывание)
Неподписанные сборки и сетевой драйвер WinDivert иногда помечаются эвристикой (например, `Trojan:Win32/Suschil!rfn`). **Не отключайте антивирус.**
- Если файл попал в карантин: откройте **Безопасность Windows → Журнал защиты**, найдите запись для `winws2.exe` / `Reopen` и нажмите **Восстановить**.
- Для разработчиков релизов: отправьте собранный установщик и `reopen-service.exe` на анализ ложного срабатывания в [Microsoft Security Intelligence (Submit a file for malware analysis)](https://www.microsoft.com/en-us/wdsi/filesubmission) с типом *Software developer → Incorrectly detected as malware*, а также подписывайте релизные сборки сертификатом EV/OV Code Signing.

#### 2. Игры с античитами (Vanguard, FACEIT AC, Easy Anti-Cheat, BattlEye)
Античиты уровня ядра конфликтуют с WinDivert. Включите в Настройках **«Приостанавливать при запуске игр с античитом»** (включено по умолчанию) — Reopen автоматически остановит обход на время игры и вернёт его после выхода.

#### 3. Конфликт с Cloudflare WARP и другими VPN / обходчиками
Активные `warp-svc.exe`, OpenVPN, WireGuard, GoodbyeDPI или другой `winws`/`winws2` искажают диагностику сети. Reopen обнаруживает их перед сканом и предлагает временно выключить.

### Приватность и лицензия
- Подробности о сетевых запросах, DPAPI и маскировке логов: [docs/PRIVACY.md](docs/PRIVACY.md).
- Инструкция для бета-тестеров из РФ: [docs/BETA_TEST_RU.md](docs/BETA_TEST_RU.md).
- Лицензия проекта: **GPL-3.0-only** ([LICENSE](LICENSE)), перечень сторонних компонентов: [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).

---

## English

**Reopen** is a Windows 10/11 (x64) desktop application that restores access to blocked or throttled services with a single button.

- **Bypass (primary, free):** local DPI bypass powered by `zapret2` (`winws2` + WinDivert) + Safe DNS (IPv4 & IPv6) strictly for selected service domains. Your IP address does not change and unrelated traffic is untouched.
- **VPN (optional secondary mode):** import your own link or subscription (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`, `tuic://`, `wireguard://`, Marzban/Remnawave/Clash/sing-box subscriptions). By default, only IP-blocked or geo-blocked services use VPN (or all traffic with Russian sites routed direct). Reopen provides no VPN servers of its own.
- **Bilingual RU + EN from day one** with automatic network-country detection (Russia: 100 verified services, Vietnam: 54 verified services) and manual override.

### Build from Source (Windows x64)

Prerequisites: **Rust (stable MSVC)**, **Node.js 24+**, **pnpm 12+**, **WebView2 Runtime**.

```powershell
pnpm install
pnpm check
node --test server/src/server.test.mjs
.\resources\fetch.ps1
# Optional: enable signed remote catalog updates (64-hex Ed25519 public key, see scripts/sign-catalog.mjs)
# $env:REOPEN_CATALOG_PUBKEY = "<hex>"
# Builds the UI, the service (beforeBuildCommand) and an NSIS installer that bundles
# reopen-service.exe + winws2 + sing-box + rule-sets:
pnpm --filter @reopen/desktop tauri build --bundles nsis
```

### Troubleshooting

- **Windows Defender / SmartScreen:** Unsigned builds and WinDivert may trigger heuristic false positives. **Never disable Defender.** Restore quarantined files via *Windows Security → Protection history*, and submit release installers to [Microsoft Security Intelligence](https://www.microsoft.com/en-us/wdsi/filesubmission) as a false positive.
- **Anti-cheats (Vanguard, FACEIT AC, EAC, BattlEye):** Keep *Game Mode* enabled in Settings so Reopen automatically pauses WinDivert while anti-cheat software runs.
- **Other VPNs / bypass tools:** Disable Cloudflare WARP, GoodbyeDPI, or other `winws`/`winws2` instances before scanning.

### License & Privacy
Licensed under **GPL-3.0-only** ([LICENSE](LICENSE)). See [docs/PRIVACY.md](docs/PRIVACY.md) and [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).
