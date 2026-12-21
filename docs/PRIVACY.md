# Политика приватности Reopen / Reopen Privacy Policy

---

## Русский

Reopen спроектирован так, чтобы работать локально на вашем компьютере и не собирать личные данные.

### Что Reopen НЕ собирает никогда
- Историю посещённых сайтов и ваши пользовательские домены («Добавить сайт»).
- Ваши VPN-ссылки, подписки, UUID, пароли и ключи. Они хранятся только локально в зашифрованном виде через Windows DPAPI и автоматически маскируются во всех логах и диагностических архивах.
- Уникальные идентификаторы компьютера, учётной записи или MAC-адреса.

### Сетевые запросы по умолчанию
1. **Определение провайдера и страны сети (при первом запуске, смене сети, выходе из сна):** один HTTPS-запрос к публичному сервису `ipwho.is` (запасной — `ipinfo.io`). Эти сервисы видят ваш IP-адрес, как любой сайт. Если запрос не прошёл, страна берётся из языка системы, а провайдер показывается как «Ваш провайдер».
2. **Проверка сервисов (скан и автопроверка раз в 10 минут, только при включённом обходе):** DNS-over-HTTPS к `1.1.1.1` и `8.8.8.8`, запрос к DNS вашего провайдера/роутера, загрузка тестовых страниц сервисов из каталога и контрольных адресов (`speed.cloudflare.com`, `www.microsoft.com`; для распознавания режима белых списков — `ya.ru`, `www.gosuslugi.ru`). Личные данные в запросы не добавляются.
3. **Замер пинга VPN-серверов:** запрос `https://www.gstatic.com/generate_204` через каждый ваш сервер.
4. **Обновление каталога сервисов (раз в сутки, только в сборках с ключом подписи):** скачивание подписанного (Ed25519) JSON-файла без личных параметров.
5. **Проверка обновлений приложения (не чаще раза в сутки):** запрос файла `latest.json` с GitHub (`github.com/prodbyEDDY/reopen/releases`). Установщик новой версии скачивается только если она вышла: в режиме «Автоматически» заранее, иначе по вашему нажатию. GitHub видит ваш IP-адрес, как любой сайт.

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
1. **ISP & network country detection (first launch, network change, wake from sleep):** one HTTPS request to the public service `ipwho.is` (fallback `ipinfo.io`). They see your IP address, like any website. If it fails, the country comes from the system language and the ISP is shown as "Your ISP".
2. **Service checks (scans, and auto-checks every 10 minutes while bypass is on):** DNS-over-HTTPS to `1.1.1.1` and `8.8.8.8`, a query to your ISP/router DNS, downloads of the catalog's test pages and of control hosts (`speed.cloudflare.com`, `www.microsoft.com`; `ya.ru`, `www.gosuslugi.ru` to recognise whitelist-only mode). No personal data is added.
3. **VPN server latency:** a request to `https://www.gstatic.com/generate_204` through each of your servers.
4. **Catalog updates (daily, only in builds with a signing key):** downloads an Ed25519-signed JSON file with no personal parameters.
5. **App update check (at most once a day):** requests `latest.json` from GitHub (`github.com/prodbyEDDY/reopen/releases`). The new installer is downloaded only when a newer version exists: ahead of time in "Automatic" mode, otherwise when you click. GitHub sees your IP address, like any website.

### Anonymous Telemetry (OFF by default)
Only if you explicitly opt in via Settings (*"Anonymously share which method worked"*), Reopen submits:
`{ asn, region, serviceId, strategyId, success, appVersion, catalogVersion }`.
The statistics server never logs or stores your IP address.

### Diagnostics Export
Diagnostic zip archives are created only when you click **Export** in Settings and saved locally. All VPN credentials and user-added domains are redacted before writing.
