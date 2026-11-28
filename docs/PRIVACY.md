# Политика приватности Reopen / Reopen Privacy Policy

---

## Русский

Reopen спроектирован так, чтобы работать локально на вашем компьютере и не собирать личные данные.

### Что Reopen НЕ собирает никогда
- Историю посещённых сайтов и ваши пользовательские домены («Добавить сайт»).
- Ваши VPN-ссылки, подписки, UUID, пароли и ключи. Они хранятся только локально в зашифрованном виде через Windows DPAPI и автоматически маскируются во всех логах и диагностических архивах.
- Уникальные идентификаторы компьютера, учётной записи или MAC-адреса.

### Сетевые запросы по умолчанию
1. **Определение провайдера и страны сети (при первом запуске или смене сети):** один HTTPS-запрос к настраиваемому эндпоинту Reopen (или резервному публичному сервису ASN без ключа), чтобы определить страну сети и название провайдера для выбора каталога. Если запрос не прошёл, приложение показывает «Ваш провайдер» и работает дальше.
2. **Обновление каталога сервисов и стратегий (раз в сутки):** скачивание подписанного (Ed25519) JSON-файла. Никакие личные параметры в запросе не передаются.
3. **Проверка обновлений приложения:** стандартный запрос метаданных релиза GitHub Releases.

### Анонимная статистика (по умолчанию ВЫКЛЮЧЕНА)
Только если вы **вручную** включили в Настройках пункт *«Отправлять анонимно, какой способ сработал»*, Reopen отправляет обезличенный отчёт вида:
`{ asn, region, serviceId, strategyId, success, appVersion, catalogVersion }`.
Сервер статистики не сохраняет ваш IP-адрес (использует его в памяти лишь для определения ASN, если клиент его не передал, и немедленно отбрасывает).

### Экспорт диагностики
Архив диагностики формируется только по вашему нажатию кнопки в Настройках и сохраняется локально на диск. Перед записью все VPN-секреты (UUID, пароли, приватные ключи, токены подписок) и пользовательские домены заменяются на `[REDACTED]`.

---

## English

Reopen is designed to run locally on your Windows PC without collecting personal data.

### What Reopen NEVER collects
- Your browsing history or custom domains added via "Add site".
- Your VPN links, subscription URLs, UUIDs, passwords, or private keys. All VPN credentials are encrypted locally via Windows DPAPI and scrubbed from all logs and diagnostic exports.
- Hardware IDs, Windows account identifiers, or MAC addresses.

### Default Network Requests
1. **ISP & network country detection (first launch / network change):** a single HTTPS request to the configured Reopen endpoint (or keyless public ASN fallback) to detect your network country and ISP name for selecting the regional service catalog. If unavailable, Reopen falls back to "Your ISP".
2. **Catalog updates (once per day):** downloads Ed25519-signed service/strategy JSON catalogs with no personal parameters.
3. **App update checks:** fetches release metadata from GitHub Releases.

### Anonymous Telemetry (OFF by default)
Only if you explicitly opt in via Settings (*"Anonymously share which method worked"*), Reopen submits:
`{ asn, region, serviceId, strategyId, success, appVersion, catalogVersion }`.
The statistics server never logs or stores your IP address.

### Diagnostics Export
Diagnostic zip archives are created only when you click **Export** in Settings and saved locally. All VPN credentials and user-added domains are redacted before writing.
