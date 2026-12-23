# Политика приватности Reopen / Reopen Privacy Policy

---

## Русский

Reopen спроектирован так, чтобы работать локально на вашем компьютере и не собирать личные данные.

### Что Reopen НЕ собирает никогда
- Историю посещённых сайтов и ваши пользовательские домены («Добавить сайт»).
- Ваши VPN-ссылки, подписки, UUID, пароли и ключи. Они хранятся только локально в зашифрованном виде через Windows DPAPI и автоматически маскируются во всех логах и диагностических архивах.
- Содержимое буфера обмена. Когда открыт экран VPN, Reopen смотрит, не скопирована ли VPN-ссылка, чтобы предложить её добавить. Всё остальное он пропускает и никуда не передаёт.
- Уникальные идентификаторы компьютера, учётной записи или MAC-адреса.

### Сетевые запросы по умолчанию
1. **Определение провайдера и страны сети (при запуске службы, смене сети, выходе из сна):** один HTTPS-запрос к публичному сервису `ipwho.is` (запасные — `ipinfo.io` и `ifconfig.co`). Эти сервисы видят ваш IP-адрес, как любой сайт. Если никто не ответил, Reopen повторит запрос позже, а пока возьмёт страну прошлой сети или языка системы и покажет «Ваш провайдер».
2. **Проверка сервисов (скан по кнопке — всегда, автопроверка раз в 10 минут — только при включённом обходе):** DNS-over-HTTPS к `1.1.1.1` и `8.8.8.8` (запасные — `1.0.0.1`, `8.8.4.4`, `9.9.9.9`), запрос к DNS вашего провайдера/роутера, загрузка страниц сервисов из каталога и сайтов, которые вы добавили сами, и контрольные адреса (`speed.cloudflare.com`, `www.microsoft.com`, `www.google.com`, `1.1.1.1`; для распознавания режима белых списков — `ya.ru`, `www.gosuslugi.ru`). Запросы подписаны именем `connectivity-check/1.0`, а для сайтов, которые отвечают только браузерам, — именем обычного Chrome. Личные данные в запросы не добавляются.
3. **Безопасный DNS (только пока он включён):** адреса сайтов узнаются у `1.1.1.1` и `8.8.8.8` вместо DNS провайдера. Примерно раз в минуту Reopen спрашивает у них адрес `dns.google`, чтобы убедиться, что они отвечают. Если не отвечают, он возвращает ваши настройки DNS.
4. **Замер пинга VPN-серверов:** запрос `https://www.gstatic.com/generate_204` через каждый ваш сервер.
5. **Обновление каталога сервисов (раз в сутки, только в сборках с ключом подписи):** скачивание подписанного (Ed25519) JSON-файла без личных параметров.
6. **Проверка обновлений приложения (раз в сутки и по кнопке в настройках; если не удалось, повтор через несколько минут):** запрос файла `latest.json` с GitHub (`github.com/prodbyEDDY/reopen/releases`). Установщик новой версии скачивается только если она вышла: в режиме «Автоматически» заранее, иначе по вашему нажатию. GitHub видит ваш IP-адрес, как любой сайт.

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
- Your clipboard. While the VPN screen is open, Reopen looks whether a VPN link has been copied, to offer adding it. Anything else is ignored and goes nowhere.
- Hardware IDs, Windows account identifiers, or MAC addresses.

### Default Network Requests
1. **ISP & network country detection (service start, network change, wake from sleep):** one HTTPS request to the public service `ipwho.is` (fallbacks: `ipinfo.io` and `ifconfig.co`). They see your IP address, like any website. If nobody answers, Reopen tries again later and meanwhile uses the country of the previous network or of the system language and shows "Your ISP".
2. **Service checks (scans whenever you start one; auto-checks every 10 minutes only while bypass is on):** DNS-over-HTTPS to `1.1.1.1` and `8.8.8.8` (fallbacks: `1.0.0.1`, `8.8.4.4`, `9.9.9.9`), a query to your ISP/router DNS, downloads of pages of the catalog's services and of the sites you added yourself, and control hosts (`speed.cloudflare.com`, `www.microsoft.com`, `www.google.com`, `1.1.1.1`; `ya.ru`, `www.gosuslugi.ru` to recognise whitelist-only mode). Requests carry the name `connectivity-check/1.0`, or that of an ordinary Chrome for sites that only answer browsers. No personal data is added.
3. **Safe DNS (only while it is on):** site addresses are looked up at `1.1.1.1` and `8.8.8.8` instead of your provider's DNS. About once a minute Reopen asks them for the address of `dns.google` to see that they answer. If they do not, it restores your DNS settings.
4. **VPN server latency:** a request to `https://www.gstatic.com/generate_204` through each of your servers.
5. **Catalog updates (daily, only in builds with a signing key):** downloads an Ed25519-signed JSON file with no personal parameters.
6. **App update check (once a day and on demand in Settings; retried after a few minutes if it fails):** requests `latest.json` from GitHub (`github.com/prodbyEDDY/reopen/releases`). The new installer is downloaded only when a newer version exists: ahead of time in "Automatic" mode, otherwise when you click. GitHub sees your IP address, like any website.

### Anonymous Telemetry (OFF by default)
Only if you explicitly opt in via Settings (*"Anonymously share which method worked"*), Reopen submits:
`{ asn, region, serviceId, strategyId, success, appVersion, catalogVersion }`.
The statistics server never logs or stores your IP address.

### Diagnostics Export
Diagnostic zip archives are created only when you click **Export** in Settings and saved locally. All VPN credentials and user-added domains are redacted before writing.
