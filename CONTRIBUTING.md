# Как помочь Reopen / Contributing to Reopen

**Русский** · [English](#english)

## Русский

Спасибо, что хотите помочь! Вот чем можно быть полезным — от самого простого к сложному.

### 1. Сообщить, что работает и что нет
Самое ценное для проекта — данные с реальных сетей. Если какой-то сервис не открывается у вашего провайдера, [создайте issue «Сервис не открывается»](https://github.com/prodbyEDDY/reopen/issues/new/choose) и укажите страну, провайдера и сервис. Для тестеров из России есть подробная [инструкция](docs/BETA_TEST_RU.md).

### 2. Предложить сервис в каталог
Каталоги лежат в `catalogs/services.json` и проверяются JSON-схемой `catalogs/services.schema.json`. В issue или PR укажите домены сервиса, страну и, если есть, ссылку на подтверждение блокировки (например, [OONI Explorer](https://explorer.ooni.org)).

### 3. Улучшить перевод
Строки интерфейса — в `locales/ru.json` и `locales/en.json`. Набор ключей в обоих файлах должен совпадать: это проверяет `pnpm i18n:check`.

### 4. Код
1. Сделайте форк и ветку от `main`.
2. Подготовьте окружение по разделу [«Для разработчиков»](README.md#для-разработчиков).
3. Перед PR запустите `pnpm check` (i18n, TypeScript, Vitest, Rust-тесты) и `cargo clippy --workspace --all-targets`.
4. Опишите в PR, что и зачем изменено, и как вы это проверили.

Правила:
- Служба выполняет только строго типизированные команды (`crates/reopen-ipc`). Не добавляйте выполнение произвольных команд или аргументов.
- Никаких секретов, VPN-ссылок и личных данных в коде, тестах и логах — для тестов используйте адреса `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` и домены `example.com`.
- Новый сторонний компонент — только с совместимой лицензией и записью в [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).

Отправляя PR, вы соглашаетесь распространять свой вклад под лицензией [GPL-3.0](LICENSE).

---

## English

Thanks for wanting to help! Here's how, from easiest to hardest.

### 1. Report what works and what doesn't
Real-network data is the most valuable thing for this project. If a service doesn't open with your provider, [open a "Service doesn't open" issue](https://github.com/prodbyEDDY/reopen/issues/new/choose) with your country, ISP and the service.

### 2. Suggest a service for the catalog
Catalogs live in `catalogs/services.json` and are validated by `catalogs/services.schema.json`. In the issue or PR, list the service's domains, the country and, if you have one, a link confirming the block (e.g. [OONI Explorer](https://explorer.ooni.org)).

### 3. Improve translations
UI strings are in `locales/ru.json` and `locales/en.json`. Both files must have the same keys — `pnpm i18n:check` verifies this.

### 4. Code
1. Fork and branch off `main`.
2. Set up the environment as described in [For developers](README.en.md#for-developers).
3. Before opening a PR run `pnpm check` (i18n, TypeScript, Vitest, Rust tests) and `cargo clippy --workspace --all-targets`.
4. Describe what you changed, why, and how you tested it.

Rules:
- The service only executes strictly typed commands (`crates/reopen-ipc`). Don't add arbitrary command or argument execution.
- No secrets, VPN links or personal data in code, tests or logs — use `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` and `example.com` in tests.
- New third-party components need a compatible license and an entry in [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md).

By submitting a PR you agree to license your contribution under [GPL-3.0](LICENSE).
