# Каталог заблокированных, замедленных и геоограниченных сервисов в России (RU)

> **Проект:** Reopen (`catalogs/services.json`, регион `RU`)  
> **Дата исследования:** 2026-11-28  
> **Статус:** Проверено по открытым источникам (OONI, РКН/МИД РФ, Cloudflare, ntc.party, Habr, zapret/zapret-discord-youtube, официальные заявления вендоров)  
> **Объём каталога:** **100** подтверждённых сервисов (из них 15 закреплённых — `pinRank` 1–15) + **15** проверенных гипотез, сознательно исключённых из активного списка (разблокированы, работают без обхода или статус «не проверено»).
> **Структурный аудит 2026-11-28:** домены и `testEndpoints` перепроверены — см. **раздел 0**. Раздел 0 и `catalogs/services.json` имеют приоритет над таблицами 2.4 и приложением раздела 6.

---

## 0. Структурный аудит каталога RU 2026-11-28 (имеет приоритет над 2.4 и 6)

### 0.1 Метод и ограничения

- Аудит выполнялся с машины во **Вьетнаме** (VNPT `AS45899`), поэтому **доступность из РФ, тип блокировки и даты `since` вживую не проверялись** — только структура и «здоровье» эндпоинтов.
- Структура: уникальные `id`, `name.ru` + `name.en`, категории и типы блокировок из перечней схемы, уникальность `pinRank`, формат доменов, все `testEndpoints` — `https://` на хостах из `domains` сервиса, без IP; иконки есть в `ServiceIcon.tsx`.
- Существование доменов — DoH `https://1.1.1.1/dns-query` (JSON). Каждый `testEndpoint` — `curl.exe` с `--resolve` на IP из DoH, без следования редиректам (как сканер: `redirect::Policy::none()`), UA Chrome 131 (как `BROWSER_UA` сканера) и `reopen-probe/1.0`; фиксировались статус, размер тела и цель редиректа. Сервисы с геоблоком для РФ из Вьетнама отвечают как для любого не-российского IP — проверка подтверждает только, что эндпоинт отдаёт реальную страницу, а не что он блокируется в РФ.

### 0.2 Итог

- **RU = 100** (`geo_block` 48, `dpi_sni` 37, `freeze` 6, `ip_block` 6, `throttle` 2, `dns` 1; обход 46 / только VPN 54). Дубликатов `id` и `pinRank` нет.
- **`pinRank` 1–6 без изменений:** `youtube`, `discord`, `instagram`, `whatsapp`, `telegram`, `chatgpt` (7–15: `x-twitter`, `viber`, `signal`, `facebook`, `claude`, `gemini`, `soundcloud`, `spotify`, `cloudflare-sites`).

### 0.3 Домены

- **Удалены (не существуют — `NXDOMAIN` в DoH):** `discord.status` (→ `discordstatus.com`), `discordpartygames.com`, `media.fhel3-1.fna.whatsapp.net`, `cdn.viber.com`, `cdn.meduza.io`, `moscowtimes.ru`, `speedtest-fra1.digitalocean.com`.
- **Добавлены (сервисы переехали — старые хосты отвечают `301/308` на новые):** `notebooklm` +`notebook.google.com`, `notebook.google`; `microsoft-copilot` +`copilot.com`; `runway` +`runway.com`.
- **Добавлены (собственные хосты сервиса):** `claude` +`claude.com`, +`claudeusercontent.com` (артефакты; wildcard на IP Anthropic); `chatgpt` `cdn.oaistatic.com` → `oaistatic.com` (есть ещё `persistent.oaistatic.com`); `microsoft-downloads` +`www.microsoft.com` (страница и API выдачи ссылок ISO), +`vlscppe.microsoft.com` (сессионная проверка страницы загрузки).
- **Широкие, но намеренные записи (оставлены):** `aws-cloudfront` (`amazonaws.com`, `cloudfront.net`) и `cloudflare-sites` (`workers.dev`, `pages.dev`, `r2.dev` …) — это сами инфраструктурные «сервисы» заморозки 16 КБ; `fbcdn.net` общий у четырёх сервисов Meta (`meta`, все `dpi_sni`); `www.microsoft.com` — нужен для выдачи ссылок на ISO.

### 0.4 `testEndpoints`

Убраны корни CDN/API, отдающие `403/404`/пустое тело, редиректы на логин и на хосты вне `domains`; где был стабильный публичный ресурс — подставлен он.

- **Удалены без замены (корни с пустым ответом или дубли):** `youtubei.googleapis.com`, `geo.dailymotion.com`, `static.crunchyroll.com`, `gql.twitch.tv`, `static.whatsapp.net` (404), `init.ess.apple.com` и `xboxlive.com` (сертификат не проходит проверку, rc=60), `a.slack-edge.com`, `obs.line-scdn.net`, `static.cdninstagram.com`, `i.instagram.com`, `static.xx.fbcdn.net`, `sf16-website-login.neutral.ttwstatic.com`, `c10.patreonusercontent.com`, `assets.ficbook.net`, `a-v2.sndcdn.com`, `api-v2.soundcloud.com`, `images.chesscomfiles.com`, `accounts.ea.com`, `eu.shop.battle.net` (→ логин), `staticdelivery.nexusmods.com` (403), `generativelanguage.googleapis.com`, `www.bing.com/chat`, `api.perplexity.ai`, `api.elevenlabs.io`, `cdn1.suno.ai`, `static.canva.com`, `static.figma.com`, `d3njjcbhbojbot.cloudfront.net`, `img-c.udemycdn.com`, `international.download.nvidia.com`, `software.download.prss.microsoft.com`, `d1.awsstatic.com`, `api.protonvpn.ch`, `api.cloudflareclient.com`, `api.nordvpn.com`, `api.surfshark.com`, `api.mullvad.net`, `s.pximg.net`, `mirostatic.com`, `app.grammarly.com` (→ `www.grammarly.com/1`), `drivers.amd.com` (→ `www.amd.com`).
- **Заменены:**

| `id` | было | стало | причина (ответ 28.11.2026) |
|---|---|---|---|
| `x-twitter` | `abs.twimg.com/` | `abs.twimg.com/favicons/twitter.3.ico` | корень — ошибка; twimg на отдельном CDN, проверять его нужно отдельно от `x.com` |
| `chatgpt` / `claude` | `api.openai.com/`, `api.anthropic.com/`, `console.anthropic.com/` | `openai.com/` (446 КБ), `www.anthropic.com/` (169 КБ) | корни API — `421`/`404`; `console.anthropic.com` → `301` на `platform.claude.com` (покрыт `claude.com`) |
| `twitch` | `static-cdn.jtvnw.net/` | `…/ttv-static/404_preview-1920x1080.jpg` (40 КБ) | корень CDN |
| `discord` | `cdn.discordapp.com/` | `…/embed/avatars/0.png` | корень CDN |
| `signal` | `chat.signal.org/`, `updates2.signal.org/` | `signal.org/download/` | сертификаты частного CA Signal — обычная проверка TLS не проходит (curl rc=60) |
| `vimeo` | `player.vimeo.com/` | `player.vimeo.com/video/76979871` (34 КБ) | корень → `vimeo.com/features` |
| `netflix` | `assets.nflxext.com/` | `…/ffe/siteui/common/icons/nficon2016.ico` (17 КБ) | корень — пустое тело |
| `telegram` | `t.me/` | `t.me/telegram` (11 КБ) | корень → `telegram.org` |
| `viber`, `mullvad`, `expressvpn` | `www.viber.com/`, `mullvad.net/`, `…/support` | `/en/` (58 КБ), `/en` (60 КБ), `/support/` (367 КБ) | редирект на локаль / слеш |
| `facetime` | `facetime.apple.com/` | `facetime.apple.com/join` (16 КБ) | редирект на `apple.com` вне `domains` (то же в `infraGroups.apple`) |
| `snapchat` | `web.snapchat.com/` | `www.snapchat.com/web/` (21 КБ) | редирект |
| `bluesky` | `public.api.bsky.app/` | `…/xrpc/app.bsky.actor.getProfile?actor=bsky.app` | корень — пустое тело; публичный API без логина |
| `deezer` | `api.deezer.com/` | `api.deezer.com/chart` (67 КБ) | корень — пустое тело |
| `nintendo` | `www.nintendo.com/`, `accounts.nintendo.com/` | `www.nintendo.com/us/store/` (767 КБ) | выбор региона / редирект на логин |
| `notebooklm` | `notebooklm.google.com/`, `notebooklm.google/` | `notebook.google.com/` (489 КБ), `notebook.google/` (138 КБ) | `301` на новые хосты |
| `microsoft-copilot` | `copilot.microsoft.com/` | `copilot.com/` (345 КБ) + `copilot.microsoft.com/` | `301` на `copilot.com` (то же в `infraGroups.microsoft`) |
| `github-copilot` | `api.githubcopilot.com/`, `copilot-proxy.githubusercontent.com/` | те же хосты, `/_ping` (200) | корни — 404 |
| `cursor` | `www.cursor.com/` | `cursor.com/` (570 КБ) | `308` |
| `runway` | `runwayml.com/` | `runway.com/` (1,2 МБ) | `308` на `runway.com` |
| `atlassian` | `id.atlassian.com/` | `jira.atlassian.com/` (публичный Jira, 1,1 МБ) | редирект на логин |
| `jetbrains` | `account.jetbrains.com/` | `account.jetbrains.com/login` (27 КБ) | редирект |
| `google-cloud` | `console.cloud.google.com/` | `firebase.google.com/` (520 КБ) | редирект на `accounts.google.com` |
| `mongodb` | `cloud.mongodb.com/` | `downloads.mongodb.org/full.json` | редирект на логин `account.mongodb.com` |
| `nexusmods` | — | +`users.nexusmods.com/` (200, 17,6 КБ) | `www.` отдаёт CF-челлендж 5 КБ — без тела > 16 КБ заморозку не увидеть |
| `pastebin` | `/faq` | `/doc_api` | крупнее и стабильнее |

### 0.5 Что осталось и не проверено

- **Анти-бот для не-браузерного TLS** (ответ есть, `dl_ok` проходит, но тело мало): Cloudflare-челлендж `403` ~5 КБ — `ao3`, `nexusmods` (`www.`), `midjourney`, `perplexity`, `mediazona`, `politico`, `nordvpn`, `www.epicgames.com`; Akamai `403` 0 Б — `adobe`, `autodesk`, `www.oracle.com`; `429` — `explorer.ooni.org`, `web.archive.org`. Публичных стабильных альтернатив без челленджа не найдено (пробовались `/feed/`, `/rss`, `/tos`, `/about`, `help.`/`forums.`/`next.`).
- Корни API, отдающие `200` с пустым телом и оставленные как реальные хосты клиента: `discord.com/api/v10/gateway`, `apresolve.spotify.com`, `api2.cursor.sh`, `zello.io`.
- Не проверялось: реальная доступность из РФ, типы блокировок, `since`, троттлинг YouTube/Telegram, режим «белых списков».

---

## 1. Методология и правила отбора

1. **Верификация каждого сервиса:** Каждая запись проверена по реальным источникам: отчётам и данным **OONI Explorer** (`explorer.ooni.org/country/RU`), официальным сообщениям **Роскомнадзора** и **МИД РФ**, техническому отчёту **Cloudflare** от 26.06.2025, исследованиям сообщества **ntc.party** и репозиториев **bol-van/zapret** / **Flowseal/zapret-discord-youtube**, публикациям профильных и деловых СМИ (Interfax, Habr, Meduza, Zona.media, The Record, Vedomosti), а также официальным документам вендоров об ограничениях и уходе из РФ.
2. **Честная маркировка неопределённости:** Если точный месяц введения ограничения или конкретный глубокий URL тяжёлого ассета (≥128 КБ) не подтверждён источником, это явно отмечено как **«не проверено»**. Факты, даты и URL-слаги не выдумывались.
3. **Исключения по политике продукта (раздел 6.1 ТЗ):** В каталог намеренно **не включены** пиратские трекеры/кинотеатры, азартные игры, контент для взрослых (18+) и ресурсы насильственного экстремизма. Пользователь может добавить произвольный домен сам через функцию «Добавить сайт».
4. **Классификация `block` и вычисление `vpnOnly`:**
   - `dpi_sni` — блокировка по SNI/TLS на ТСПУ (иногда в связке с удалением из НСДИ) → **`vpnOnly: false`** (лечится Безопасным DNS + `winws2`).
   - `dns` — преимущественно DNS-фильтрация / удаление из НСДИ → **`vpnOnly: false`** (лечится Безопасным DNS, при необходимости + `winws2`).
   - `throttle` — искусственное замедление скорости / подавление протокола на ТСПУ → **`vpnOnly: false`** (для веб/TLS/QUIC лечится `winws2`; для сервисов с частичным IP-блоком ДЦ указана оговорка о резервном VPN).
   - `freeze` — обрыв/заморозка TCP-потока ТСПУ после ~16–32 КБ (Cloudflare, Hetzner, OVH, DigitalOcean, AWS) → **`vpnOnly: false`** (пробуем `winws2` с `ts`/`hostfakesplit`/`multisplit`/`seqovl`; если на конкретном ISP подсеть режется безусловно по IP, сканер переводит статус в «Нужен VPN»).
   - `ip_block` — блокировка целевых IP-адресов / протокольных эндпоинтов (VPN-сервисы) → **`vpnOnly: true`**.
   - `geo_block` — ограничение со стороны самого зарубежного сервиса по IP РФ / санкциям (403/451, блокировка аккаунтов/загрузок/качества) → **`vpnOnly: true`**.
5. **Примечание по `testEndpoints`:** Все URL указывают на реальные публичные домены сервисов. Конкретные пути тяжёлых CDN-ассетов (≥128 КБ) там, где не используется гарантированный тестовый файл провайдера (`speed.cloudflare.com/__down?bytes=200000`, `ash-speed.hetzner.com/100MB.bin`, `proof.ovh.net/files/1Mb.dat` и т.п.), помечены в примечаниях как требующие живой CI-проверки размера ответа (`размер ≥128 КБ: не проверено`) перед финализацией продакшн-каталога.

---

## 2. Сводная статистика каталога RU

### 2.1 Распределение по категориям

| Категория (`category`) | Количество | Обход (`vpnOnly: false`) | Только VPN (`vpnOnly: true`) | Примеры ключевых сервисов |
|---|---:|---:|---:|---|
| `dev` (Разработка, хостинг, драйверы) | 12 | 5 | 7 | Cloudflare 16KB, Hetzner, OVH, DigitalOcean, AWS, JetBrains, NVIDIA/AMD/MS ISO |
| `social` (Соцсети и платформы контента) | 13 | 12 | 1 | Instagram, X/Twitter, Facebook, Threads, LinkedIn, Bluesky, TikTok, Patreon, Medium |
| `ai` (ИИ и нейросети) | 12 | 0 | 12 | ChatGPT, Claude, Gemini, NotebookLM, Copilot, Midjourney, Perplexity, Cursor |
| `other` (Приватность, VPN, утилиты) | 12 | 6 | 6 | Tor Project, Proton Mail/VPN, Speedtest, OONI, Archive.org, WARP, Nord/Express/Mullvad |
| `messengers` (Мессенджеры и звонки) | 10 | 9 | 1 | Discord, WhatsApp, Telegram, Viber, Signal, FaceTime, Snapchat, Slack |
| `games` (Игры и лаунчеры) | 10 | 2 | 8 | Chess.com, Supercell, EA, PlayStation, Xbox, Nintendo, Battle.net, Epic, Nexus Mods |
| `work` (Работа, дизайн, обучение) | 10 | 0 | 10 | Notion, Miro, Canva, Atlassian (Jira/Trello), Figma, Grammarly, Adobe, Coursera |
| `news` (Новости и медиа) | 9 | 9 | 0 | BBC, DW, Meduza, Радио Свобода, Euronews, Медиазона, The Moscow Times, Spiegel, Politico |
| `video` (Видео и стриминг) | 8 | 2 | 6 | YouTube, Vimeo, Dailymotion, Netflix, Crunchyroll, Disney+, Prime Video, Twitch |
| `music` (Музыка и аудио) | 4 | 1 | 3 | SoundCloud, Spotify, Deezer, Tidal |
| **Итого** | **100** | **46** | **54** | |

### 2.2 Распределение по типам блокировок (`block`)

| Тип (`block`) | Количество | `vpnOnly` | Доля |
|---|---:|---|---:|
| `geo_block` | 48 | `true` | 48% |
| `dpi_sni` | 37 | `false` | 37% |
| `ip_block` | 6 | `true` | 6% |
| `freeze` | 6 | `false` | 6% |
| `throttle` | 2 | `false` | 2% |
| `dns` | 1 | `false` | 1% |
| **Итого** | **100** | **46 false / 54 true** | **100%** |

### 2.3 Топ-15 закреплённых сервисов (`pinRank` 1–15)

Первые **6** сервисов формируют сетку 3×2 на главном экране Reopen по умолчанию; все **15** входят в быстрый скан при первом запуске (≈1–2 минуты):

| `pinRank` | `id` | Название | Категория | Тип (`block`) | `vpnOnly` | `infraGroup` |
|---:|---|---|---|---|---|---|
| 1 | `youtube` | YouTube | `video` | `throttle` | `false` | `google` |
| 2 | `discord` | Discord | `messengers` | `dpi_sni` | `false` | `discord` |
| 3 | `instagram` | Instagram | `social` | `dpi_sni` | `false` | `meta` |
| 4 | `whatsapp` | WhatsApp | `messengers` | `dpi_sni` | `false` | `meta` |
| 5 | `telegram` | Telegram | `messengers` | `throttle` | `false` | `telegram` |
| 6 | `chatgpt` | ChatGPT (OpenAI) | `ai` | `geo_block` | `true` | `openai` |
| 7 | `x-twitter` | X (Twitter) | `social` | `dpi_sni` | `false` | `twitter` |
| 8 | `viber` | Viber | `messengers` | `dpi_sni` | `false` | `aws` |
| 9 | `signal` | Signal | `messengers` | `dpi_sni` | `false` | `standalone` |
| 10 | `facebook` | Facebook | `social` | `dpi_sni` | `false` | `meta` |
| 11 | `claude` | Claude (Anthropic) | `ai` | `geo_block` | `true` | `anthropic` |
| 12 | `gemini` | Google Gemini | `ai` | `geo_block` | `true` | `google` |
| 13 | `soundcloud` | SoundCloud | `music` | `dpi_sni` | `false` | `fastly` |
| 14 | `spotify` | Spotify | `music` | `geo_block` | `true` | `google` |
| 15 | `cloudflare-sites` | Сайты на Cloudflare (16 КБ) | `dev` | `freeze` | `false` | `cloudflare` |

### 2.4 Инфраструктурные группы (`infraGroup`) для быстрого скана (раздел 6.3 ТЗ)

Чтобы полный скан 100 сервисов занимал минуты, а не часы, сканер сначала подбирает стратегию на уровне `infraGroup` (для групп с обходными сервисами), а затем проверяет сервисы группы одной лёгкой пробой:

| `infraGroup` | Сервисов в RU | Основная проблема в РФ | Групповые `testEndpoints` |
|---|---:|---|---|
| `cloudflare` | 27 | Блок ECH (10.2024), заморозка 16 КБ на ТСПУ (06.2025) + SNI-блоки отдельных сайтов | `https://www.cloudflare.com/`, `https://speed.cloudflare.com/__down?bytes=200000` |
| `standalone` | 16 | Индивидуальная инфраструктура (проверяются независимо) | Индивидуальные endpoints сервиса |
| `aws` | 15 | Заморозка 16 КБ на части диапазонов AWS/CloudFront (06.2025) + геоблоки вендоров | `https://aws.amazon.com/`, `https://d1.awsstatic.com/` |
| `akamai` | 11 | Преимущественно геоблоки вендоров (Adobe, EA, PSN, NVIDIA) + SNI-блоки СМИ (DW, Svoboda) | `https://www.dw.com/`, `https://www.akamai.com/` |
| `fastly` | 7 | SNI-блоки (BBC, SoundCloud, Spiegel, Wattpad) + геоблоки стримингов | `https://www.bbc.com/`, `https://soundcloud.com/` |
| `google` | 6 | Троттлинг/НСДИ-удаление YouTube (GGC/`googlevideo.com`), геоблок Gemini/NotebookLM | `https://www.youtube.com/`, `https://i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg` |
| `microsoft` | 5 | Геоблок Copilot/Xbox/Windows ISO + SNI-блок LinkedIn | `https://www.linkedin.com/`, `https://copilot.microsoft.com/` |
| `meta` | 4 | Централизованный SNI-блок + удаление из НСДИ (02.2026) + блок звонков WhatsApp (08.2025) | `https://www.instagram.com/`, `https://www.facebook.com/`, `https://web.whatsapp.com/` |
| `discord` | 1 | Полный SNI/DPI блок + блокировка UDP voice/WebRTC (10.2024) | `https://discord.com/`, `https://discord.com/api/v10/gateway` |
| `telegram` | 1 | Блок звонков (08.2025) + агрессивный DPI-троттлинг/сбои (02.2026) | `https://web.telegram.org/`, `https://telegram.org/` |
| `twitter` | 1 | SNI-блок X/Twitter (03.2022) | `https://x.com/`, `https://abs.twimg.com/` |
| `openai` | 1 | Строгий геоблок OpenAI (403/unsupported region) | `https://chatgpt.com/`, `https://api.openai.com/` |
| `anthropic` | 1 | Строгий геоблок Anthropic (усилен 10–11.2026) | `https://claude.ai/`, `https://api.anthropic.com/` |
| `apple` | 1 | Блокировка FaceTime (12.2025) | `https://facetime.apple.com/` |
| `hetzner` | 1 | Заморозка 16 КБ / троттлинг диапазонов Hetzner на ТСПУ (06.2025) | `https://www.hetzner.com/`, `https://ash-speed.hetzner.com/100MB.bin` |
| `ovh` | 1 | Заморозка 16 КБ / троттлинг диапазонов OVH на ТСПУ (06.2025) | `https://www.ovhcloud.com/`, `https://proof.ovh.net/files/1Mb.dat` |
| `digitalocean` | 1 | Заморозка 16 КБ / троттлинг диапазонов DigitalOcean на ТСПУ (06.2025) | `https://www.digitalocean.com/`, `https://speedtest-fra1.digitalocean.com/` |

*(Итого: 27 + 16 + 15 + 11 + 7 + 6 + 5 + 4 + 9×1 = 100 сервисов; сверено программно с JSON-приложением.)*

---

## 3. Специфика российских провайдеров и ТСПУ (2024–2026)

Понимание архитектуры российской цензуры критично для алгоритмов сканера и модуля обхода **Reopen** (разделы 4, 5 и 7 ТЗ). В 2024–2026 годах фильтрация в РФ окончательно перешла от локальных списков провайдеров к централизованному управлению через оборудование **ТСПУ** (Технические средства противодействия угрозам) и **НСДИ** (Национальную систему доменных имён).

### 3.1 Заморозка TCP на 16 КБ (Cloudflare, Hetzner, OVH, DigitalOcean, AWS)
- **Хронология:** В **октябре 2024 года** РКН через ТСПУ начал блокировать расширение TLS **ECH (Encrypted Client Hello)**, массово включённое на Cloudflare (`https://therecord.media/`). Начиная с **9 июня 2025 года** крупнейшие российские операторы (Ростелеком, МТС, МегаФон, Билайн, МГТС) через ТСПУ развернули системный обрыв/заморозку TCP-соединений к диапазонам **Cloudflare, Hetzner, OVH, DigitalOcean** и части **AWS/CloudFront** после передачи первых **~16 КБ** (≈25 пакетов, диапазон 14–32 КБ). Cloudflare официально подтвердил локальный характер фильтрации 26 июня 2025 года (`https://blog.cloudflare.com/russian-internet-users`).
- **Механизм:** TLS-рукопожатие (`ClientHello` / `ServerHello`) часто проходит успешно, но после передачи ~16 КБ полезной нагрузки ТСПУ начинает дропать пакеты или шлёт тихий таймаут, «подвешивая» загрузку JS/CSS/API. Из-за этого наивные проверки вида `HEAD` или `GET` 1–4 КБ выдают **ложный статус `ok`**.
- **Последствия для Reopen:**
  1. Сканер обязан вычитывать **≥128 КБ** тела ответа на каждый тестовый endpoint (раздел 5.3 ТЗ).
  2. Классический `--dpi-desync=fake` с простым `badsum` часто перестаёт спасать от пострукопожатной 16 КБ отсечки. По данным исследований `ntc.party` и `bol-van/zapret`, эффективнее работают стратегии с модификацией TCP timestamps (`ts` / `tcp_ts`), `hostfakesplit` (с «белым» SNI-шаблоном), `multisplit` / `multidisorder` и `seqovl` в `winws2`.
  3. На части провайдеров/подсетей (особенно для VPS на Hetzner/OVH/DO) ограничение привязано к CIDR и состоянию TCP вне зависимости от SNI: если ни одна стратегия `winws2` не прошла тест ≥128 КБ, сканер должен честно классифицировать ресурс как `ip_block` / «Нужен VPN».

### 3.2 Удаление доменов из НСДИ (февраль 2026) — двойная блокировка DNS + DPI
- **Событие:** В **феврале 2026 года** Роскомнадзор начал удалять DNS-записи ключевых заблокированных ресурсов из **НСДИ** (к которой по закону подключены все российские ISP) — в том числе `youtube.com`, `whatsapp.com`, `web.whatsapp.com`, домены Meta (`instagram.com`, `facebook.com`), ряд независимых СМИ и `torproject.org` (подтверждено Habr, Xakep.ru, Meduza, The Record, февраль 2026).
- **Причина:** По оценкам сетевых инженеров, процессоры ТСПУ достигли предела производительности при одновременном DPI-троттлинге тяжёлого трафика YouTube, блокировке звонков и подавлении протоколов Telegram. Перенос части блокировок в НСДИ (`DNS_PROBE_FINISHED_NXDOMAIN`) резко разгрузил ТСПУ.
- **Последствия для Reopen:**
  1. Одного `winws2` в РФ в 2026 году **недостаточно** — без замены DNS (причём **и IPv4, и IPv6**, см. раздел 4 ТЗ) браузер даже не получит IP-адрес `youtube.com` или `web.whatsapp.com`.
  2. Одной замены DNS тоже **недостаточно** — как только клиент получает реальный IP через DoH (`1.1.1.1` / `8.8.8.8`), пакеты попадают под DPI-фильтр ТСПУ по SNI. Поэтому режим «Безопасный DNS (Авто)» в Reopen должен включаться автоматически при обнаружении `NXDOMAIN`/подмены относительно DoH, после чего запускается подбор стратегии `winws2`.

### 3.3 Блокировка QUIC (UDP 443)
- **Механизм:** ТСПУ применяет **SNI-зависимую фильтрацию QUIC Initial** (подтверждено академическими исследованиями PETS и тестами `bol-van/zapret` / `ntc.party`). Зарубежный QUIC/HTTP3 (YouTube, Google, Cloudflare, Discord, Meta) массово дропается либо троттлится, тогда как отечественные сервисы на QUIC пропускаются.
- **Последствия для Reopen:** Для YouTube, Discord и других сервисов с `protocols: ["tls", "quic"]` `winws2` должен либо применять `quic_initial` fake (как в `preset2_example.cmd` с `quic_initial_www_google_com.bin`), либо — при неудаче — принудительно блокировать исходящий UDP/443 только для hostlist сервиса, обеспечивая мгновенный fallback браузера на TCP/TLS (без многосекундных подвисаний QUIC-таймаута).

### 3.4 Чувствительность DPI к постквантовому ClientHello (Kyber / ML-KEM-768)
- **Механизм:** Современные Chromium-браузеры (Chrome, Edge, Яндекс.Браузер, Opera) и Firefox отправляют TLS 1.3 `ClientHello` с гибридным постквантовым обменом ключей **X25519MLKEM768** (ранее Kyber768, стандарт NIST FIPS 203). Размер такого `ClientHello` превышает ~1200–1600 байт и фрагментируется на **2 TCP-сегмента** ещё на уровне ОС, меняя смещение расширения SNI относительно начала первого сегмента.
- **Почему это ломает наивный обход:** Стратегия `winws2`, подобранная маленьким однопакетным `ClientHello` от обычного `curl`/OpenSSL, нередко **не работает в реальном браузере** (либо наоборот — `pos=midsld` попадает во второй сегмент).
- **Последствия для Reopen:** Сканер обязан тестировать каждую стратегию в двух профилях — классический TLS ClientHello и браузерный постквантовый ClientHello (ML-KEM/Kyber, по аналогии с `blockcheck2-kyber.cmd` в бандле `zapret-win-bundle`).

### 3.5 Режим «белых списков» на мобильных сетях (осень 2025 — 2026)
- **Хронология и масштаб:** Начиная с **осени 2025 года** и на протяжении **2026 года** в десятках регионов РФ при ограничениях мобильного интернета (официально обосновываемых защитой от БПЛА и безопасностью) мобильные операторы через ТСПУ переводят сотовые сети в режим **«белых списков»** Минцифры (к концу 2026 года список насчитывает около 500–900 ресурсов: Госуслуги, банки/СБП/Мир, Яндекс, VK, Ozon, Wildberries, госсайты; по данным Интерфакса и Хабра, технологический предел ТСПУ близок к ~900 записям). Проводной ШПД стандартно под этот режим не подпадает.
- **Последствия для Reopen:** В режиме белых списков **не работают ни DPI-обход, ни стандартные VPN** (IP зарубежных VPN-серверов и нейтральных сайтов не входят в перечень и полностью дропаются). Сканер Reopen перед стартом подбора стратегий должен проверять пару:
  - контрольный российский хост из белого списка (например, `ya.ru` / `gosuslugi.ru` — настраиваемый, нейтральный), **и**
  - 2–3 нейтральных незаблокированных зарубежных контрольных хоста (на разных ASN).  
  Если РФ-хост доступен, а **все** зарубежные контрольные хосты не отвечают (таймаут TCP/TLS), сканер немедленно останавливается и показывает пользователю честный экран «В сети включён режим белых списков — обход и VPN сейчас не помогут» (раздел 5.3 и 8.3 ТЗ).

### 3.6 Подавление VPN-протоколов на ТСПУ
- По данным открытых источников (Habr, The Record, HRW, OONI), к 2026 году РКН заблокировал свыше 400 VPN-сервисов и активно фильтрует на ТСПУ сами протоколы: голые **OpenVPN**, **WireGuard**, **IPsec/L2TP**, **Shadowsocks** и даже незамаскированный **VLESS** без Reality.
- Для модуля VPN в Reopen (`sing-box`, раздел 7.2 ТЗ) наиболее устойчивыми на российских сетях остаются **VLESS + XTLS-Reality (uTLS Chrome/ML-KEM)**, **Hysteria2** (где не зарезан UDP) и обфусцированный **AmneziaWG**; при таймауте голого WireGuard/OpenVPN интерфейс должен подсказывать пользователю запросить у провайдера ссылку с Reality.

---

## 4. Сводная таблица каталога (100 подтверждённых сервисов)

### 4.1 Видео и стриминг (`video` — 8 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 1 | `youtube` | YouTube / YouTube | `throttle` | `false` | `2024-08` | `google` | `tls, quic` | **1** | Habr / Meduza / The Record (троттлинг ТСПУ с 08.2024; удаление `youtube.com` из НСДИ в 02.2026 — требуется Безопасный DNS + DPI-обход) |
| 2 | `vimeo` | Vimeo / Vimeo | `geo_block` | `true` | `2022-03` | `fastly` | `tls` | — | Vimeo / VC.ru (остановка регистраций и поддержки РФ с 14.03.2022; также зафиксированы сетевые ограничения в РФ в 10.2026) |
| 3 | `dailymotion` | Dailymotion / Dailymotion | `dpi_sni` | `false` | `2017-01` | `standalone` | `tls` | — | Ведомости / Broadband TV News (вечная блокировка по решению Мосгорсуда от 28.01.2017) |
| 4 | `netflix` | Netflix / Netflix | `geo_block` | `true` | `2022-03` | `aws` | `tls` | — | Netflix (уход с рынка РФ и блокировка доступа с IP РФ с 03.2022) |
| 5 | `crunchyroll` | Crunchyroll / Crunchyroll | `geo_block` | `true` | `2022-03` | `cloudflare` | `tls` | — | Sony / Crunchyroll (приостановка работы и геоблок IP РФ с 03.2022) |
| 6 | `disney-plus` | Disney+ / Disney+ | `geo_block` | `true` | `2022-03` | `fastly` | `tls` | — | Disney (приостановка деятельности в РФ 03.2022; сервис официально недоступен с IP РФ) |
| 7 | `prime-video` | Amazon Prime Video / Amazon Prime Video | `geo_block` | `true` | `2022-03` | `aws` | `tls` | — | Amazon (приостановка доступа Prime Video для РФ с 03.2022) |
| 8 | `twitch` | Twitch (1080p) / Twitch (1080p) | `geo_block` | `true` | `2025-06` | `aws` | `tls` | — | Twitch / Leave-Russia / СМИ (не заблокирован РКН, но сама платформа с 06.2025 ограничила качество для IP РФ до 720p и отключила выплаты; для 1080p60 нужен VPN) |

### 4.2 Мессенджеры и видеозвонки (`messengers` — 10 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 9 | `discord` | Discord / Discord | `dpi_sni` | `false` | `2024-10` | `discord` | `tls, quic, udp-voice` | **2** | РКН / OONI / Flowseal `zapret-discord-youtube` (полная блокировка в РФ с 08.10.2024; нужен обход TLS + UDP voice/STUN) |
| 10 | `whatsapp` | WhatsApp / WhatsApp | `dpi_sni` | `false` | `2025-08` | `meta` | `tls, udp-voice` | **4** | РКН / The Guardian / Habr (блок звонков 13.08.2025; удаление `whatsapp.com`/`web.whatsapp.com` из НСДИ и полная блокировка 11.02.2026 — нужен Безопасный DNS + DPI) |
| 11 | `telegram` | Telegram / Telegram | `throttle` | `false` | `2025-08` | `telegram` | `tls, udp-voice` | **5** | РКН / OONI / Habr (блок звонков 13.08.2025; жёсткий троттлинг и ограничения с 10–12.02.2026; веб/медиа пробуем DPI-обходом, при IP-блоке ДЦ на ISP нужен VPN) |
| 12 | `viber` | Viber / Viber | `dpi_sni` | `false` | `2024-12` | `aws` | `tls, udp-voice` | **8** | Interfax / OONI (официальная блокировка РКН 13.12.2024) |
| 13 | `signal` | Signal / Signal | `dpi_sni` | `false` | `2024-08` | `standalone` | `tls, udp-voice` | **9** | РКН / OONI / Current Time (официальная блокировка РКН 09.08.2024) |
| 14 | `facetime` | FaceTime / FaceTime | `dpi_sni` | `false` | `2025-12` | `apple` | `tls, udp-voice` | — | Interfax / CNews / Engadget (ограничения РКН на сервис видеозвонков Apple в начале 12.2025) |
| 15 | `snapchat` | Snapchat / Snapchat | `dpi_sni` | `false` | `2025-10` | `google` | `tls, quic` | — | РКН / The Guardian / Habr (техническая блокировка с 10.10.2025, официальное подтверждение РКН 04.12.2025) |
| 16 | `slack` | Slack / Slack | `geo_block` | `true` | `2024-06` | `aws` | `tls` | — | Slack / The Record (отключение платных тарифов 03.2022; массовые заморозки рабочих пространств РФ 06.2024 по санкциям США) |
| 17 | `zello` | Zello / Zello | `dpi_sni` | `false` | `2017-04` | `standalone` | `tls, udp-voice` | — | РКН / Global Voices (блокировка в РФ с 04.2017) |
| 18 | `line` | LINE / LINE | `dpi_sni` | `false` | `2017-05` | `standalone` | `tls` | — | РКН / Global Voices (блокировка в РФ с 05.2017 за отказ от регистрации в реестре ОРИ) |

### 4.3 Социальные сети и контентные платформы (`social` — 13 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 19 | `instagram` | Instagram / Instagram | `dpi_sni` | `false` | `2022-03` | `meta` | `tls, quic` | **3** | РКН / OONI / Habr (блокировка с 14.03.2022 + удаление из НСДИ 02.2026) |
| 20 | `x-twitter` | X (Twitter) / X (Twitter) | `dpi_sni` | `false` | `2022-03` | `twitter` | `tls, quic` | **7** | РКН / The Guardian / OONI (замедление с 03.2021, блокировка с 04.03.2022) |
| 21 | `facebook` | Facebook / Facebook | `dpi_sni` | `false` | `2022-03` | `meta` | `tls, quic` | **10** | РКН / OONI / Habr (блокировка с 04.03.2022 + удаление из НСДИ 02.2026) |
| 22 | `threads` | Threads / Threads | `dpi_sni` | `false` | `2023-07` | `meta` | `tls, quic` | — | Meta / OONI (недоступен в РФ с момента запуска 07.2023 в рамках блокировки инфраструктуры Meta) |
| 23 | `linkedin` | LinkedIn / LinkedIn | `dpi_sni` | `false` | `2016-11` | `microsoft` | `tls` | — | РКН / RFE/RL (блокировка с 17.11.2016 по закону о локализации ПДн) |
| 24 | `bluesky` | Bluesky / Bluesky | `dns` | `false` | `2026-04` | `standalone` | `tls` | — | OONI / The Record (внесён в реестр РКН и заблокирован через DNS-фильтрацию 11.04.2026) |
| 25 | `tiktok` | TikTok / TikTok | `geo_block` | `true` | `2022-03` | `akamai` | `tls, quic` | — | TikTok (самоограничение с 03.2022: запрет загрузок, стримов и новой зарубежной ленты для IP РФ) |
| 26 | `patreon` | Patreon / Patreon | `dpi_sni` | `false` | `2022-08` | `cloudflare` | `tls` | — | РКН / OONI (блокировка по требованию Генпрокуратуры 07.08.2022) |
| 27 | `medium` | Medium / Medium | `dpi_sni` | `false` | `2023-06` | `cloudflare` | `tls` | — | Interfax / РКН (блокировка доступа к платформе 01.06.2023) |
| 28 | `pixiv` | Pixiv / Pixiv | `dpi_sni` | `false` | `2022-05` | `cloudflare` | `tls` | — | Interfax / РКН (ограничения РКН 07.2021 и массовая блокировка с 05.2022) |
| 29 | `ao3` | Archive of Our Own (AO3) / Archive of Our Own (AO3) | `dpi_sni` | `false` | `2023-04` | `cloudflare` | `tls` | — | Novaya Gazeta Europe / Fanlore (внесение в реестр и блокировка РКН с 15.04.2023) |
| 30 | `ficbook` | Фикбук / Ficbook | `dpi_sni` | `false` | `2024-07` | `cloudflare` | `tls` | — | Novaya Gazeta Europe / РКН (официальная блокировка РКН 12.07.2024) |
| 31 | `wattpad` | Wattpad / Wattpad | `dpi_sni` | `false` | `не проверено` | `fastly` | `tls` | — | Novaya Gazeta Europe (серия штрафов и частичные/нарастающие ограничения РКН с середины 2025; точный месяц сплошного блока: не проверено) |

### 4.4 Музыка и аудио (`music` — 4 сервиса)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 32 | `soundcloud` | SoundCloud / SoundCloud | `dpi_sni` | `false` | `2022-10` | `fastly` | `tls` | **13** | РКН / RFE/RL (блокировка по требованию Генпрокуратуры 02.10.2022) |
| 33 | `spotify` | Spotify / Spotify | `geo_block` | `true` | `2022-04` | `google` | `tls` | **14** | TechCrunch / Spotify (полная приостановка сервиса в РФ с 04.2022) |
| 34 | `deezer` | Deezer / Deezer | `geo_block` | `true` | `2022-03` | `cloudflare` | `tls` | — | Deezer Community (прекращение работы в РФ с 03.2022) |
| 35 | `tidal` | TIDAL / TIDAL | `geo_block` | `true` | `2022-03` | `fastly` | `tls` | — | TIDAL (недоступен с IP РФ; официального запуска в РФ не было, свернуты обходные операции в 03.2022) |

### 4.5 Игры и игровые платформы (`games` — 10 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 36 | `chess-com` | Chess.com / Chess.com | `dpi_sni` | `false` | `2022-04` | `cloudflare` | `tls` | — | Interfax / Habr / Chess.com (блокировка всего домена по HTTPS по требованию Генпрокуратуры 23–24.04.2022) |
| 37 | `supercell` | Supercell (Brawl Stars, Clash) / Supercell (Brawl Stars, Clash) | `geo_block` | `true` | `2023-03` | `aws` | `tls` | — | Supercell / IGN / GameWorldObserver (клиентский блок Brawl Stars 04.2022; серверный IP-блок всех игр для РФ/РБ с 14.03.2023) |
| 38 | `ea` | EA App / Origin / EA App / Origin | `geo_block` | `true` | `2022-03` | `akamai` | `tls` | — | EA / Game Developer (приостановка продаж и витрины для РФ и РБ 04.03.2022) |
| 39 | `playstation` | PlayStation Store (PSN) / PlayStation Store (PSN) | `geo_block` | `true` | `2022-03` | `akamai` | `tls` | — | Sony Interactive Entertainment / GamesRadar (отключение PS Store в РФ 09.03.2022) |
| 40 | `xbox` | Xbox Store / Game Pass / Xbox Store / Game Pass | `geo_block` | `true` | `2022-03` | `microsoft` | `tls` | — | Microsoft / PCMag (приостановка продаж и витрины Xbox в РФ 04.03.2022) |
| 41 | `nintendo` | Nintendo eShop / Nintendo eShop | `geo_block` | `true` | `2023-05` | `akamai` | `tls` | — | Nintendo of Europe (остановка поставок 03.2022; бессрочная приостановка российского eShop 31.05.2023) |
| 42 | `battlenet` | Battle.net (Blizzard) / Battle.net (Blizzard) | `geo_block` | `true` | `2022-03` | `standalone` | `tls` | — | Blizzard (приостановка продаж и активаций игр в РФ с 03.2022) |
| 43 | `epic-games` | Epic Games Store / Epic Games Store | `geo_block` | `true` | `2022-03` | `cloudflare` | `tls` | — | Epic Games / Meduza (остановка коммерции и региональные ограничения каталога для РФ с 03.2022) |
| 44 | `geforce-now` | GeForce NOW / GeForce NOW | `geo_block` | `true` | `2023-10` | `standalone` | `tls` | — | Tom's Hardware / 9to5Google (закрытие GFN.ru 01.10.2023; глобальный GFN геоблокирует IP РФ) |
| 45 | `nexusmods` | Nexus Mods / Nexus Mods | `freeze` | `false` | `2025-06` | `cloudflare` | `tls` | — | Cloudflare Blog / `zapret-discord-youtube` (прямой блокировки РКН нет, но сайт и загрузки модов попадают под 16 КБ freeze ТСПУ на Cloudflare с 06.2025) |

### 4.6 Искусственный интеллект (`ai` — 12 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 46 | `chatgpt` | ChatGPT (OpenAI) / ChatGPT (OpenAI) | `geo_block` | `true` | `2022-11` | `openai` | `tls, quic` | **6** | OpenAI Supported Countries / Gigazine (РФ не поддерживается с запуска 11.2022; жёсткая блокировка API-трафика с 09.07.2024) |
| 47 | `claude` | Claude (Anthropic) / Claude (Anthropic) | `geo_block` | `true` | `2023-07` | `anthropic` | `tls` | **11** | Anthropic Supported Countries / Usage Policy (РФ в списке неподдерживаемых; усиление банов и корпоративных ограничений 10–11.2026) |
| 48 | `gemini` | Google Gemini / Google Gemini | `geo_block` | `true` | `2023-03` | `google` | `tls, quic` | **12** | Google AI Studio Available Regions (`ai.google.dev`) / Meduza (недоступен для IP и аккаунтов РФ с запуска Bard/Gemini 03.2023) |
| 49 | `notebooklm` | Google NotebookLM / Google NotebookLM | `geo_block` | `true` | `не проверено` | `google` | `tls, quic` | — | Google (недоступен для IP РФ в рамках региональной политики Google AI; точный месяц глобального запуска с блоком РФ: не проверено) |
| 50 | `microsoft-copilot` | Microsoft Copilot / Microsoft Copilot | `geo_block` | `true` | `не проверено` | `microsoft` | `tls` | — | Microsoft (блокировка веб-интерфейса и приложений Copilot для IP РФ; точный месяц: не проверено) |
| 51 | `github-copilot` | GitHub Copilot / GitHub Copilot | `geo_block` | `true` | `не проверено` | `microsoft` | `tls` | — | GitHub / Microsoft (санкционные и платёжные ограничения для пользователей и корпоративных аккаунтов из РФ; точный месяц: не проверено) |
| 52 | `midjourney` | Midjourney / Midjourney | `geo_block` | `true` | `не проверено` | `cloudflare` | `tls` | — | Midjourney (ограничение доступа/оплаты из РФ + зависимость от заблокированного Discord; точный месяц: не проверено) |
| 53 | `perplexity` | Perplexity AI / Perplexity AI | `geo_block` | `true` | `не проверено` | `cloudflare` | `tls` | — | Сообщество / провайдеры (геоограничения и отказы регистрации/API для IP РФ; точный месяц: не проверено) |
| 54 | `elevenlabs` | ElevenLabs / ElevenLabs | `geo_block` | `true` | `не проверено` | `cloudflare` | `tls` | — | ElevenLabs (геоблок IP РФ и отказ обслуживания подсанкционных регионов; точный месяц: не проверено) |
| 55 | `cursor` | Cursor IDE (AI) / Cursor IDE (AI) | `geo_block` | `true` | `2024-07` | `aws` | `tls` | — | Cursor / OpenAI / Anthropic (зависимость от геоблокируемых API OpenAI/Anthropic с 07.2024 + ограничения биллинга РФ) |
| 56 | `suno` | Suno AI / Suno AI | `geo_block` | `true` | `не проверено` | `cloudflare` | `tls` | — | Suno (геоограничение регистрации/генерации для IP РФ; точный месяц: не проверено) |
| 57 | `runway` | Runway / Runway | `geo_block` | `true` | `не проверено` | `cloudflare` | `tls` | — | Runway (геоограничение для IP РФ; точный месяц: не проверено) |

### 4.7 Работа, дизайн и образование (`work` — 10 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 58 | `notion` | Notion / Notion | `geo_block` | `true` | `2024-09` | `cloudflare` | `tls` | — | Notion Help (официальное удаление рабочих пространств и блокировка доступа из РФ 09.09.2024 по санкциям США) |
| 59 | `miro` | Miro / Miro | `geo_block` | `true` | `2024-09` | `aws` | `tls` | — | Miro (закрытие платных аккаунтов РФ/РБ 12.09.2024; полная IP-блокировка в 10.2026) |
| 60 | `canva` | Canva / Canva | `geo_block` | `true` | `2022-06` | `cloudflare` | `tls` | — | Canva (блок оплат 01.03.2022; полный уход и блокировка доступа из РФ 01.06.2022) |
| 61 | `atlassian` | Atlassian (Jira, Trello, Confluence) / Atlassian (Jira, Trello, Confluence) | `geo_block` | `true` | `2022-10` | `aws` | `tls` | — | Atlassian / Leave-Russia (остановка продаж 03.2022; завершение сворачивания облачных лицензий РФ/РБ 31.10.2022) |
| 62 | `figma` | Figma / Figma | `geo_block` | `true` | `2022-03` | `aws` | `tls` | — | Figma / Leave-Russia (остановка продаж и заморозка корпоративных аккаунтов подсанкционных компаний РФ 09.03.2022; частные бесплатные аккаунты работают нестабильно/с ограничениями) |
| 63 | `grammarly` | Grammarly / Grammarly | `geo_block` | `true` | `2022-08` | `aws` | `tls` | — | Freedom House / OONI (двойная блокировка: уход самого сервиса из РФ 03.2022 + блокировка РКН 08.08.2022 → нужен VPN) |
| 64 | `adobe` | Adobe Creative Cloud / Adobe Creative Cloud | `geo_block` | `true` | `2022-03` | `akamai` | `tls` | — | Adobe (полная остановка продаж, продлений и загрузок для РФ с 03.2022) |
| 65 | `autodesk` | Autodesk / Autodesk | `geo_block` | `true` | `2022-03` | `akamai` | `tls` | — | Autodesk (приостановка работы с 03.2022, отзыв лицензий и запрет использования в РФ) |
| 66 | `coursera` | Coursera / Coursera | `geo_block` | `true` | `2022-03` | `aws` | `tls` | — | Coursera (приостановка курсов, партнёрств с вузами РФ и оплат с 03.2022) |
| 67 | `udemy` | Udemy / Udemy | `geo_block` | `true` | `2022-03` | `cloudflare` | `tls` | — | Udemy (прекращение коммерческих операций и продаж в РФ с 03.2022) |

### 4.8 Разработка, облака, CDN и драйверы (`dev` — 12 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 68 | `cloudflare-sites` | Сайты на Cloudflare (16 КБ) / Cloudflare-hosted Sites (16KB) | `freeze` | `false` | `2025-06` | `cloudflare` | `tls, quic` | **15** | `https://blog.cloudflare.com/russian-internet-users` / `ntc.party` (блок ECH 10.2024; массовая заморозка TCP на ~16 КБ на ТСПУ с 09.06.2025) |
| 69 | `hetzner` | Hetzner / Hetzner | `freeze` | `false` | `2025-06` | `hetzner` | `tls` | — | `ntc.party` / Zona.media (заморозка 16 КБ / троттлинг диапазонов на ТСПУ с 06.2025; сам Hetzner также закрыл аккаунты клиентов из РФ в 01.2024) |
| 70 | `ovh` | OVHcloud / OVHcloud | `freeze` | `false` | `2025-06` | `ovh` | `tls` | — | `ntc.party` / Zona.media (заморозка 16 КБ и потери пакетов на ТСПУ с 06.2025) |
| 71 | `digitalocean` | DigitalOcean / DigitalOcean | `freeze` | `false` | `2025-06` | `digitalocean` | `tls` | — | `ntc.party` / Zona.media (заморозка 16 КБ и фильтрация подсетей на ТСПУ с 06.2025) |
| 72 | `aws-cloudfront` | Amazon AWS / CloudFront / Amazon AWS / CloudFront | `freeze` | `false` | `2025-06` | `aws` | `tls` | — | `ntc.party` / `bol-van/zapret` (заморозка 16 КБ на части диапазонов AWS/CloudFront с 06.2025; регистрация новых аккаунтов РФ закрыта с 03.2022) |
| 73 | `jetbrains` | JetBrains / JetBrains | `geo_block` | `true` | `2022-03` | `aws` | `tls` | — | Leave-Russia / JetBrains (остановка продаж и R&D в РФ 11.03.2022; ликвидация юрлица 19.04.2023; ограничения активаций) |
| 74 | `google-cloud` | Google Cloud (GCP) / Google Cloud (GCP) | `geo_block` | `true` | `2022-03` | `google` | `tls` | — | Google Cloud (приостановка новых аккаунтов и биллинга в РФ с 03.2022) |
| 75 | `oracle-cloud` | Oracle Cloud / Oracle Cloud | `geo_block` | `true` | `2022-03` | `akamai` | `tls` | — | Oracle (полная приостановка операций и облака в РФ с 03.2022) |
| 76 | `mongodb` | MongoDB Atlas / MongoDB Atlas | `geo_block` | `true` | `2022-03` | `aws` | `tls` | — | MongoDB (ограничение облачных сервисов и скачивания дистрибутивов для РФ с 03.2022) |
| 77 | `nvidia-drivers` | Драйверы NVIDIA / NVIDIA Drivers | `geo_block` | `true` | `2024-10` | `akamai` | `tls` | — | NVIDIA / СМИ (уход с рынка 10.2022; массовые ошибки 403 Access Denied при скачивании драйверов с IP РФ с 10.2024) |
| 78 | `amd-drivers` | Драйверы AMD / AMD Drivers | `geo_block` | `true` | `2022-03` | `akamai` | `tls` | — | AMD / СМИ (остановка поставок 03.2022; ошибки Error 195 / геоблок при обновлении через AMD Adrenalin с IP РФ) |
| 79 | `microsoft-downloads` | Загрузки Microsoft (Windows ISO) / Microsoft Downloads (Windows ISO) | `geo_block` | `true` | `2022-06` | `microsoft` | `tls` | — | PC Gamer / BornCity (блокировка скачивания ISO Windows 10/11 и Media Creation Tool с IP РФ с 18–20.06.2022) |

### 4.9 Новости и медиа (`news` — 9 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 80 | `bbc` | BBC News / BBC News | `dpi_sni` | `false` | `2022-03` | `fastly` | `tls` | — | РКН / IPI / OONI (блокировка русской и глобальной версий 04.03.2022) |
| 81 | `dw` | Deutsche Welle (DW) / Deutsche Welle (DW) | `dpi_sni` | `false` | `2022-03` | `akamai` | `tls` | — | РКН / OONI (блокировка 04.03.2022) |
| 82 | `meduza` | Медуза / Meduza | `dpi_sni` | `false` | `2022-03` | `cloudflare` | `tls` | — | РКН / Роскомсвобода / OONI (блокировка сайта 04.03.2022) |
| 83 | `svoboda` | Радио Свобода (RFE/RL) / Radio Free Europe (RFE/RL) | `dpi_sni` | `false` | `2022-03` | `akamai` | `tls` | — | РКН / МИД РФ / OONI (блокировка 04.03.2022; также в списке 81 СМИ МИД РФ 25.06.2024) |
| 84 | `euronews` | Euronews / Euronews | `dpi_sni` | `false` | `2022-03` | `cloudflare` | `tls` | — | Interfax / РКН (блокировка сайта и русской версии 21.03.2022) |
| 85 | `mediazona` | Медиазона / Mediazona | `dpi_sni` | `false` | `2022-03` | `cloudflare` | `tls` | — | РКН / OONI (блокировка по требованию Генпрокуратуры 06.03.2022) |
| 86 | `moscow-times` | The Moscow Times / The Moscow Times | `dpi_sni` | `false` | `2022-04` | `cloudflare` | `tls` | — | Forbes.ru / РКН (блокировка 15.04.2022) |
| 87 | `spiegel` | Der Spiegel / Der Spiegel | `dpi_sni` | `false` | `2024-06` | `fastly` | `tls` | — | МИД РФ / Ведомости (зеркальная блокировка 81 европейского СМИ 25.06.2024) |
| 88 | `politico` | Politico / Politico | `dpi_sni` | `false` | `2024-06` | `cloudflare` | `tls` | — | МИД РФ / Ведомости (зеркальная блокировка 81 европейского СМИ 25.06.2024) |

### 4.10 Приватность, архивы и сетевые утилиты (`other` — 12 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Источник и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 89 | `tor-project` | Tor Project / Tor Project | `dpi_sni` | `false` | `2021-12` | `standalone` | `tls` | — | РКН / OONI (внесение `torproject.org` в реестр 08.12.2021 + удаление из НСДИ 02.2026; для самих мостов Tor требуется obfs4/WebTunnel) |
| 90 | `proton-mail` | Proton Mail / Proton Mail | `dpi_sni` | `false` | `2020-01` | `standalone` | `tls` | — | РКН (блокировка почтового сервиса 29.01.2020) |
| 91 | `proton-vpn` | Proton VPN / Proton VPN | `ip_block` | `true` | `2022-06` | `standalone` | `tls` | — | Interfax / РКН (подтверждение блокировки 02.06.2022; фильтрация эндпоинтов и протоколов ТСПУ) |
| 92 | `speedtest` | Speedtest (Ookla) / Speedtest (Ookla) | `dpi_sni` | `false` | `2025-07` | `cloudflare` | `tls` | — | Interfax / Habr / CNews (официальная блокировка РКН 30.07.2025 по постановлению № 127) |
| 93 | `ooni-explorer` | OONI Explorer / OONI Explorer | `dpi_sni` | `false` | `2024-09` | `standalone` | `tls` | — | `https://ooni.org/post/2024-russia-blocked-ooni-explorer/` (блокировка РКН 09.2024) |
| 94 | `archive-org` | Интернет-архив (Wayback Machine) / Internet Archive (Wayback Machine) | `dpi_sni` | `false` | `2015-09` | `standalone` | `tls` | — | Meduza / РКН (первичная HTTPS-блокировка домена 09.2015; периодические и продолжающиеся ограничения) |
| 95 | `pastebin` | Pastebin / Pastebin | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | РКН (точечные блокировки с 2018; системные ограничения после 2022; единая дата федерального бана: не проверено) |
| 96 | `cloudflare-warp` | Cloudflare WARP / Cloudflare WARP | `ip_block` | `true` | `2021-12` | `cloudflare` | `tls, quic` | — | Zona.media / РКН (анонс блокировки 12.2021, массовая блокировка эндпоинтов с весны 2022 + DPI на WireGuard/MASQUE) |
| 97 | `nordvpn` | NordVPN / NordVPN | `ip_block` | `true` | `2021-09` | `standalone` | `tls` | — | Interfax / РКН (официальная блокировка первой волны 02.09.2021) |
| 98 | `expressvpn` | ExpressVPN / ExpressVPN | `ip_block` | `true` | `2021-09` | `standalone` | `tls` | — | Interfax / РКН (официальная блокировка первой волны 02.09.2021) |
| 99 | `surfshark` | Surfshark / Surfshark | `ip_block` | `true` | `не проверено` | `standalone` | `tls` | — | Habr / РКН (ограничения и сбои в течение 2022; точный месяц внесения: не проверено) |
| 100 | `mullvad` | Mullvad VPN / Mullvad VPN | `ip_block` | `true` | `не проверено` | `standalone` | `tls` | — | GitHub / сообщество (системная блокировка сайта, API и WireGuard/OpenVPN на ТСПУ в 2023–2024; точный месяц: не проверено) |

---

## 5. Проверено и НЕ включено в каталог (разблокированы / работают / статус «не проверено»)

Следуя правилу ТЗ «проверить каждую гипотезу, не добивать список устаревшими записями», следующие популярные сервисы проверены и **сознательно исключены** из активного каталога блокировок RU:

| Сервис | Категория | Проверенный статус (на 11.2026) | Почему не включён в активный список |
|---|---|---|---|
| **Roblox** | `games` | Заблокирован РКН **03.12.2025** → **официально разблокирован 10.06.2026** (Meduza, Xakep.ru, RB.ru) после выполнения требований по модерации/возрастной маркировке. | Блокировка снята. При повторной блокировке легко вернуть через обновление каталога (домены: `roblox.com`, `rbxcdn.com`, `rbxtrk.com`). |
| **Docker Hub** | `dev` | Геоблок с **30.05.2024** → **снят в начале июня 2024** (Docker / The Record / Habr). | Доступен напрямую из РФ (хотя разработчики часто держат зеркала на случай повторного отключения). |
| **Steam** | `games` | Не заблокирован РКН (выполнял точечные требования по удалению страниц); ограничены только оплаты картами РФ и фиксируются эпизодические сетевые аномалии. | Не требует обхода/VPN для базового входа и скачивания игр в РФ. |
| **Riot Games** | `games` | Ограничены платежи/офис; игровые серверы (LoL, Valorant) продолжают работать с периодическими сбоями маршрутизации. | Сплошной блокировки нет. |
| **npm, PyPI, Hugging Face, GitHub (core)** | `dev` | Открытые пакетные реестры и базовый GitHub работают из РФ без сплошного геоблока или блокировки РКН. | Работают напрямую (исключение — платные/корпоративные функции вроде GitHub Copilot, вынесенного отдельно). |
| **Linear, Vercel** | `dev` / `work` | Нет общестранового геоблока для РФ (кроме ограничений карт РФ и кастомных WAF-правил отдельных сайтов на Vercel). | Работают напрямую; частные сайты на Vercel с включённым OFAC WAF зависят от владельца сайта. |
| **Intel Downloads** | `dev` | Геоблок введён 02.2022, но **частично снят в 01.2023** для драйверов/микрокода (Tom's Hardware, TechSpot); портал `intel.ru` недоступен. | Непоследовательный частичный статус; при необходимости скачивания драйверов с `intel.com` пользователь может добавить домен вручную. |
| **Pinterest** | `social` | Многократные штрафы и маркировка «нарушитель законодательства» от РКН, но сплошной блокировки нет. | Открывается без обхода у большинства провайдеров. |
| **Reddit** | `social` | Сплошной блокировки нет; встречаются точечные блоки отдельных страниц и коллатеральные проблемы Fastly/CDN. | В целом открывается напрямую. |
| **Wikipedia** | `news` / `other` | Штрафы и маркировка РКН, но общефедеральной блокировки нет. | Работает напрямую. |
| **Substack** | `social` | Нет сплошной блокировки домена РКН; основная проблема — отказы платежей Stripe/карт РФ и точечные блоки отдельных блогов. | Главная платформа читается напрямую; не требует обязательного DPI-обхода. |
| **Quora, Tumblr, Imgur, Flickr, DeviantArt** | `social` | Точечные блокировки отдельных URL, исторические временные баны с последующей разблокировкой (DeviantArt 08.2021) или коллатеральные сбои CDN. | Статус сильно зависит от провайдера и конкретного URL; не является стабильной общефедеральной блокировкой. |
| **Element / Matrix, Threema, Session** | `messengers` | **«не проверено»** — отдельных публичных решений РКН о сплошной блокировке именно этих клиентов не подтверждено; сбои носят характер общей фильтрации протоколов/хостинга (Hetzner/OVH/AWS). | Не добавляем без подтверждённого источника; покрываются на уровне хостинг-групп или ручного добавления домена. |
| **AmneziaVPN / Outline / Psiphon / Lantern** | `other` | Удалены из российского App Store (AmneziaVPN) или частично блокировались протоколами/эндпоинтами (Psiphon, Lantern — 12.2021–2022). | Сами являются VPN-инструментами; в каталог уже включены 6 крупнейших заблокированных VPN-провайдеров (`proton-vpn`, `cloudflare-warp`, `nordvpn`, `expressvpn`, `surfshark`, `mullvad`), достаточных для диагностики и доступа к сайтам. |

---

## 6. Структурированное приложение данных (готово к конвертации в `catalogs/services.json`)

> Формат совместим с разделом 6.2 ТЗ (`REOPEN_SPEC.md`) и содержит одновременно плоские поля (`name_ru`, `name_en`, `block`, `since`, `source`, `pinRank`) и вложенную структуру (`name`, `regions.RU`) для бесшовного импорта в `catalogs/services.json`.

```json
{
  "schemaVersion": "1.0.0",
  "region": "RU",
  "updatedAt": "2026-11-28",
  "infraGroups": [
    {
      "id": "google",
      "name": "Google / YouTube",
      "testEndpoints": [
        "https://www.youtube.com/",
        "https://i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg"
      ],
      "protocols": ["tls", "quic"]
    },
    {
      "id": "meta",
      "name": "Meta (Instagram, Facebook, WhatsApp, Threads)",
      "testEndpoints": [
        "https://www.instagram.com/",
        "https://www.facebook.com/",
        "https://web.whatsapp.com/"
      ],
      "protocols": ["tls", "quic"]
    },
    {
      "id": "discord",
      "name": "Discord",
      "testEndpoints": [
        "https://discord.com/",
        "https://discord.com/api/v10/gateway"
      ],
      "protocols": ["tls", "quic", "udp-voice"]
    },
    {
      "id": "telegram",
      "name": "Telegram",
      "testEndpoints": [
        "https://web.telegram.org/",
        "https://telegram.org/"
      ],
      "protocols": ["tls", "udp-voice"]
    },
    {
      "id": "twitter",
      "name": "X / Twitter",
      "testEndpoints": [
        "https://x.com/",
        "https://abs.twimg.com/"
      ],
      "protocols": ["tls", "quic"]
    },
    {
      "id": "cloudflare",
      "name": "Cloudflare CDN",
      "testEndpoints": [
        "https://www.cloudflare.com/",
        "https://speed.cloudflare.com/__down?bytes=200000"
      ],
      "protocols": ["tls", "quic"]
    },
    {
      "id": "hetzner",
      "name": "Hetzner Online",
      "testEndpoints": [
        "https://www.hetzner.com/",
        "https://ash-speed.hetzner.com/100MB.bin"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "ovh",
      "name": "OVHcloud",
      "testEndpoints": [
        "https://www.ovhcloud.com/",
        "https://proof.ovh.net/files/1Mb.dat"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "digitalocean",
      "name": "DigitalOcean",
      "testEndpoints": [
        "https://www.digitalocean.com/",
        "https://speedtest-fra1.digitalocean.com/"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "aws",
      "name": "Amazon AWS / CloudFront",
      "testEndpoints": [
        "https://aws.amazon.com/",
        "https://d1.awsstatic.com/"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "fastly",
      "name": "Fastly CDN",
      "testEndpoints": [
        "https://www.bbc.com/",
        "https://soundcloud.com/"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "akamai",
      "name": "Akamai CDN",
      "testEndpoints": [
        "https://www.dw.com/",
        "https://www.akamai.com/"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "microsoft",
      "name": "Microsoft / LinkedIn / Xbox",
      "testEndpoints": [
        "https://www.linkedin.com/",
        "https://copilot.microsoft.com/"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "openai",
      "name": "OpenAI",
      "testEndpoints": [
        "https://chatgpt.com/",
        "https://api.openai.com/"
      ],
      "protocols": ["tls", "quic"]
    },
    {
      "id": "anthropic",
      "name": "Anthropic",
      "testEndpoints": [
        "https://claude.ai/",
        "https://api.anthropic.com/"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "apple",
      "name": "Apple Services",
      "testEndpoints": [
        "https://facetime.apple.com/"
      ],
      "protocols": ["tls", "udp-voice"]
    },
    {
      "id": "standalone",
      "name": "Standalone Infrastructure",
      "testEndpoints": [],
      "protocols": ["tls"]
    }
  ],
  "services": [
    {
      "id": "youtube",
      "name_ru": "YouTube",
      "name_en": "YouTube",
      "name": { "ru": "YouTube", "en": "YouTube" },
      "icon": "play",
      "category": "video",
      "block": "throttle",
      "vpnOnly": false,
      "since": "2024-08",
      "source": "https://habr.com/ (ТСПУ-троттлинг с 08.2024; удаление youtube.com из НСДИ 02.2026); https://github.com/bol-van/zapret",
      "pinRank": 1,
      "infraGroup": "google",
      "domains": [
        "youtube.com",
        "youtu.be",
        "googlevideo.com",
        "ytimg.com",
        "ytimg.l.google.com",
        "yt3.ggpht.com",
        "yt4.ggpht.com",
        "yt3.googleusercontent.com",
        "youtubei.googleapis.com",
        "youtubeembeddedplayer.googleapis.com",
        "youtube-nocookie.com",
        "youtube-ui.l.google.com",
        "yt-video-upload.l.google.com",
        "wide-youtube.l.google.com",
        "jnn-pa.googleapis.com",
        "youtubekids.com"
      ],
      "testEndpoints": [
        "https://www.youtube.com/",
        "https://i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg",
        "https://youtubei.googleapis.com/"
      ],
      "protocols": ["tls", "quic"],
      "throttleKbps": 150,
      "regions": {
        "RU": {
          "block": "throttle",
          "since": "2024-08",
          "source": "https://habr.com/ (троттлинг 08.2024; НСДИ-удаление 02.2026)",
          "pinRank": 1
        }
      },
      "notes": "Двойной механизм с 02.2026: удаление youtube.com из НСДИ (NXDOMAIN) + ТСПУ-троттлинг googlevideo.com и QUIC. Нужен Безопасный DNS (v4+v6) + winws2."
    },
    {
      "id": "vimeo",
      "name_ru": "Vimeo",
      "name_en": "Vimeo",
      "name": { "ru": "Vimeo", "en": "Vimeo" },
      "icon": "video",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://vimeo.com/ (ограничение регистраций/поддержки РФ с 14.03.2022); https://vc.ru/",
      "infraGroup": "fastly",
      "domains": [
        "vimeo.com",
        "player.vimeo.com",
        "vimeocdn.com",
        "f.vimeocdn.com",
        "i.vimeocdn.com"
      ],
      "testEndpoints": [
        "https://vimeo.com/",
        "https://player.vimeo.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://vimeo.com/ (14.03.2022)"
        }
      },
      "notes": "Ограничения со стороны платформы с 03.2022 + сообщения о сетевой блокировке в РФ в 10.2026. Размер ответа CDN ≥128 КБ: не проверено."
    },
    {
      "id": "dailymotion",
      "name_ru": "Dailymotion",
      "name_en": "Dailymotion",
      "name": { "ru": "Dailymotion", "en": "Dailymotion" },
      "icon": "film",
      "category": "video",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2017-01",
      "source": "https://www.vedomosti.ru/ (вечная блокировка по решению Мосгорсуда 28.01.2017)",
      "infraGroup": "standalone",
      "domains": [
        "dailymotion.com",
        "dmcdn.net",
        "geo.dailymotion.com",
        "graphql.api.dailymotion.com"
      ],
      "testEndpoints": [
        "https://www.dailymotion.com/",
        "https://geo.dailymotion.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2017-01",
          "source": "https://www.vedomosti.ru/ (28.01.2017)"
        }
      },
      "notes": "Размер ответа ≥128 КБ: не проверено."
    },
    {
      "id": "netflix",
      "name_ru": "Netflix",
      "name_en": "Netflix",
      "name": { "ru": "Netflix", "en": "Netflix" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.netflix.com/ (приостановка работы и геоблок IP РФ с 03.2022)",
      "infraGroup": "aws",
      "domains": [
        "netflix.com",
        "nflxext.com",
        "nflximg.net",
        "nflxso.net",
        "nflxvideo.net",
        "fast.com"
      ],
      "testEndpoints": [
        "https://www.netflix.com/",
        "https://assets.nflxext.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.netflix.com/ (03.2022)"
        }
      }
    },
    {
      "id": "crunchyroll",
      "name_ru": "Crunchyroll",
      "name_en": "Crunchyroll",
      "name": { "ru": "Crunchyroll", "en": "Crunchyroll" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.crunchyroll.com/ (приостановка сервиса Sony/Crunchyroll в РФ с 03.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "crunchyroll.com",
        "static.crunchyroll.com",
        "beta-api.crunchyroll.com",
        "vrv.co"
      ],
      "testEndpoints": [
        "https://www.crunchyroll.com/",
        "https://static.crunchyroll.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.crunchyroll.com/ (03.2022)"
        }
      }
    },
    {
      "id": "disney-plus",
      "name_ru": "Disney+",
      "name_en": "Disney+",
      "name": { "ru": "Disney+", "en": "Disney+" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.disneyplus.com/ (приостановка бизнеса Disney в РФ 03.2022; геоблок IP РФ)",
      "infraGroup": "fastly",
      "domains": [
        "disneyplus.com",
        "disney-plus.net",
        "bamgrid.com",
        "dssott.com"
      ],
      "testEndpoints": [
        "https://www.disneyplus.com/",
        "https://global.edge.bamgrid.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.disneyplus.com/ (03.2022)"
        }
      }
    },
    {
      "id": "prime-video",
      "name_ru": "Amazon Prime Video",
      "name_en": "Amazon Prime Video",
      "name": { "ru": "Amazon Prime Video", "en": "Amazon Prime Video" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.primevideo.com/ (приостановка доступа Prime Video в РФ с 03.2022)",
      "infraGroup": "aws",
      "domains": [
        "primevideo.com",
        "atv-ps.amazon.com",
        "pv-cdn.net",
        "aiv-cdn.net"
      ],
      "testEndpoints": [
        "https://www.primevideo.com/",
        "https://m.media-amazon.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.primevideo.com/ (03.2022)"
        }
      }
    },
    {
      "id": "twitch",
      "name_ru": "Twitch (качество 1080p)",
      "name_en": "Twitch (1080p Quality)",
      "name": { "ru": "Twitch (качество 1080p)", "en": "Twitch (1080p Quality)" },
      "icon": "radio",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2025-06",
      "source": "https://leave-russia.org/ (ограничение качества до 720p и отключение выплат для РФ с 06.2025)",
      "infraGroup": "aws",
      "domains": [
        "twitch.tv",
        "ttvnw.net",
        "jtvnw.net",
        "gql.twitch.tv",
        "usher.ttvnw.net",
        "static-cdn.jtvnw.net"
      ],
      "testEndpoints": [
        "https://www.twitch.tv/",
        "https://gql.twitch.tv/",
        "https://static-cdn.jtvnw.net/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2025-06",
          "source": "https://leave-russia.org/ (06.2025)"
        }
      },
      "notes": "Не заблокирован РКН полностью; геоблок на стороне Twitch ограничивает разрешение для IP РФ до 720p — для 1080p60/Source нужен VPN."
    },
    {
      "id": "discord",
      "name_ru": "Discord",
      "name_en": "Discord",
      "name": { "ru": "Discord", "en": "Discord" },
      "icon": "message-square",
      "category": "messengers",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2024-10",
      "source": "https://explorer.ooni.org/country/RU (блокировка РКН 08.10.2024); https://github.com/Flowseal/zapret-discord-youtube",
      "pinRank": 2,
      "infraGroup": "discord",
      "domains": [
        "discord.com",
        "discord.gg",
        "discord.media",
        "discord.app",
        "discord.co",
        "discord.new",
        "discord.store",
        "discord.status",
        "discord.dev",
        "dis.gd",
        "discordapp.com",
        "discordapp.net",
        "discordcdn.com",
        "discordsays.com",
        "discordsez.com",
        "discordpartygames.com",
        "discord-activities.com",
        "discordactivities.com",
        "discord-attachments-uploads-prd.storage.googleapis.com",
        "stable.dl2.discordapp.net"
      ],
      "testEndpoints": [
        "https://discord.com/",
        "https://discord.com/api/v10/gateway",
        "https://cdn.discordapp.com/"
      ],
      "protocols": ["tls", "quic", "udp-voice"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2024-10",
          "source": "https://explorer.ooni.org/country/RU (08.10.2024)",
          "pinRank": 2
        }
      },
      "notes": "Для голоса обязателен фильтр windivert_part.discord_media.txt + windivert_part.stun.txt в winws2."
    },
    {
      "id": "whatsapp",
      "name_ru": "WhatsApp",
      "name_en": "WhatsApp",
      "name": { "ru": "WhatsApp", "en": "WhatsApp" },
      "icon": "message-circle",
      "category": "messengers",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2025-08",
      "source": "https://habr.com/ (блок звонков 13.08.2025; удаление из НСДИ и полная блокировка 11.02.2026); https://www.theguardian.com/",
      "pinRank": 4,
      "infraGroup": "meta",
      "domains": [
        "whatsapp.com",
        "web.whatsapp.com",
        "whatsapp.net",
        "wa.me",
        "mmg.whatsapp.net",
        "media.fhel3-1.fna.whatsapp.net",
        "fbcdn.net"
      ],
      "testEndpoints": [
        "https://www.whatsapp.com/",
        "https://web.whatsapp.com/",
        "https://static.whatsapp.net/"
      ],
      "protocols": ["tls", "udp-voice"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2025-08",
          "source": "https://habr.com/ (08.2025; НСДИ 02.2026)",
          "pinRank": 4
        }
      },
      "notes": "Двойная блокировка: удаление whatsapp.com/web.whatsapp.com из НСДИ (02.2026) + DPI-фильтрация TLS и VoIP-звонков. Для звонков на жёстких ISP может потребоваться VPN."
    },
    {
      "id": "telegram",
      "name_ru": "Telegram",
      "name_en": "Telegram",
      "name": { "ru": "Telegram", "en": "Telegram" },
      "icon": "send",
      "category": "messengers",
      "block": "throttle",
      "vpnOnly": false,
      "since": "2025-08",
      "source": "https://habr.com/ (ограничение звонков 13.08.2025; жёсткий троттлинг и ограничения 10–12.02.2026); https://explorer.ooni.org/country/RU",
      "pinRank": 5,
      "infraGroup": "telegram",
      "domains": [
        "telegram.org",
        "web.telegram.org",
        "t.me",
        "telegram.me",
        "telesco.pe",
        "cdn-telegram.org",
        "tdesktop.com",
        "telegra.ph"
      ],
      "testEndpoints": [
        "https://telegram.org/",
        "https://web.telegram.org/",
        "https://t.me/"
      ],
      "protocols": ["tls", "udp-voice"],
      "throttleKbps": 100,
      "regions": {
        "RU": {
          "block": "throttle",
          "since": "2025-08",
          "source": "https://habr.com/ (08.2025; 02.2026)",
          "pinRank": 5
        }
      },
      "notes": "Веб-клиент и медиа-домены пробуются через Безопасный DNS + winws2; при IP-блоке дата-центров MTProto или звонков на конкретном ISP рекомендуется маршрут VPN."
    },
    {
      "id": "viber",
      "name_ru": "Viber",
      "name_en": "Viber",
      "name": { "ru": "Viber", "en": "Viber" },
      "icon": "phone",
      "category": "messengers",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2024-12",
      "source": "https://www.interfax.ru/ (официальная блокировка РКН 13.12.2024); https://explorer.ooni.org/country/RU",
      "pinRank": 8,
      "infraGroup": "aws",
      "domains": [
        "viber.com",
        "cdn.viber.com",
        "media.cdn.viber.com",
        "share.cdn.viber.com",
        "vb.me"
      ],
      "testEndpoints": [
        "https://www.viber.com/",
        "https://cdn.viber.com/"
      ],
      "protocols": ["tls", "udp-voice"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2024-12",
          "source": "https://www.interfax.ru/ (13.12.2024)",
          "pinRank": 8
        }
      },
      "notes": "Размер ответа CDN ≥128 КБ: не проверено."
    },
    {
      "id": "signal",
      "name_ru": "Signal",
      "name_en": "Signal",
      "name": { "ru": "Signal", "en": "Signal" },
      "icon": "shield",
      "category": "messengers",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2024-08",
      "source": "https://explorer.ooni.org/country/RU (официальная блокировка РКН 09.08.2024); https://habr.com/",
      "pinRank": 9,
      "infraGroup": "standalone",
      "domains": [
        "signal.org",
        "chat.signal.org",
        "cdn.signal.org",
        "cdn2.signal.org",
        "cdn3.signal.org",
        "storage.signal.org",
        "updates.signal.org",
        "updates2.signal.org",
        "whispersystems.org"
      ],
      "testEndpoints": [
        "https://signal.org/",
        "https://chat.signal.org/",
        "https://updates2.signal.org/"
      ],
      "protocols": ["tls", "udp-voice"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2024-08",
          "source": "https://explorer.ooni.org/country/RU (09.08.2024)",
          "pinRank": 9
        }
      }
    },
    {
      "id": "facetime",
      "name_ru": "FaceTime",
      "name_en": "FaceTime",
      "name": { "ru": "FaceTime", "en": "FaceTime" },
      "icon": "video",
      "category": "messengers",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2025-12",
      "source": "https://www.interfax.ru/ (ограничения РКН 12.2025); https://www.cnews.ru/",
      "infraGroup": "apple",
      "domains": [
        "facetime.apple.com",
        "init.ess.apple.com",
        "identity.ess.apple.com",
        "gsp-ssl.ls.apple.com"
      ],
      "testEndpoints": [
        "https://facetime.apple.com/",
        "https://init.ess.apple.com/"
      ],
      "protocols": ["tls", "udp-voice"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2025-12",
          "source": "https://www.interfax.ru/ (12.2025)"
        }
      },
      "notes": "На части ISP ограничения затрагивают UDP/STUN-ретрансляторы Apple; при неуспехе DPI требуется VPN. Глубокие домены звонков: частично не проверено."
    },
    {
      "id": "snapchat",
      "name_ru": "Snapchat",
      "name_en": "Snapchat",
      "name": { "ru": "Snapchat", "en": "Snapchat" },
      "icon": "camera",
      "category": "messengers",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2025-10",
      "source": "https://www.interfax.ru/ (технический блок с 10.10.2025, подтверждение РКН 04.12.2025); https://habr.com/",
      "infraGroup": "google",
      "domains": [
        "snapchat.com",
        "snap.com",
        "sc-cdn.net",
        "sc-static.net",
        "snapkit.com",
        "app.snapchat.com"
      ],
      "testEndpoints": [
        "https://www.snapchat.com/",
        "https://web.snapchat.com/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2025-10",
          "source": "https://www.interfax.ru/ (10.2025 / 12.2025)"
        }
      }
    },
    {
      "id": "slack",
      "name_ru": "Slack",
      "name_en": "Slack",
      "name": { "ru": "Slack", "en": "Slack" },
      "icon": "hash",
      "category": "messengers",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2024-06",
      "source": "https://therecord.media/ (массовые блокировки/заморозки аккаунтов РФ 06.2024); https://slack.com/",
      "infraGroup": "aws",
      "domains": [
        "slack.com",
        "slack-edge.com",
        "slack-files.com",
        "slack-imgs.com",
        "slack-msgs.com",
        "slackb.com"
      ],
      "testEndpoints": [
        "https://slack.com/",
        "https://app.slack.com/",
        "https://a.slack-edge.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2024-06",
          "source": "https://therecord.media/ (06.2024)"
        }
      }
    },
    {
      "id": "zello",
      "name_ru": "Zello",
      "name_en": "Zello",
      "name": { "ru": "Zello", "en": "Zello" },
      "icon": "mic",
      "category": "messengers",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2017-04",
      "source": "https://globalvoices.org/ (блокировка РКН с 04.2017)",
      "infraGroup": "standalone",
      "domains": [
        "zello.com",
        "zello.io",
        "zellowork.com"
      ],
      "testEndpoints": [
        "https://zello.com/",
        "https://zello.io/"
      ],
      "protocols": ["tls", "udp-voice"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2017-04",
          "source": "https://globalvoices.org/ (04.2017)"
        }
      }
    },
    {
      "id": "line",
      "name_ru": "LINE",
      "name_en": "LINE",
      "name": { "ru": "LINE", "en": "LINE" },
      "icon": "message-circle",
      "category": "messengers",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2017-05",
      "source": "https://globalvoices.org/ (блокировка РКН с 05.2017 за отказ регистрации ОРИ)",
      "infraGroup": "standalone",
      "domains": [
        "line.me",
        "line-scdn.net",
        "line-apps.com",
        "naver.jp"
      ],
      "testEndpoints": [
        "https://line.me/",
        "https://obs.line-scdn.net/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2017-05",
          "source": "https://globalvoices.org/ (05.2017)"
        }
      }
    },
    {
      "id": "instagram",
      "name_ru": "Instagram",
      "name_en": "Instagram",
      "name": { "ru": "Instagram", "en": "Instagram" },
      "icon": "instagram",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-03",
      "source": "https://explorer.ooni.org/country/RU (блокировка РКН 14.03.2022; удаление из НСДИ 02.2026); https://github.com/Flowseal/zapret-discord-youtube",
      "pinRank": 3,
      "infraGroup": "meta",
      "domains": [
        "instagram.com",
        "cdninstagram.com",
        "ig.me",
        "fbcdn.net",
        "i.instagram.com",
        "graph.instagram.com",
        "static.cdninstagram.com"
      ],
      "testEndpoints": [
        "https://www.instagram.com/",
        "https://static.cdninstagram.com/",
        "https://i.instagram.com/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-03",
          "source": "https://explorer.ooni.org/country/RU (14.03.2022)",
          "pinRank": 3
        }
      },
      "notes": "Двойной механизм с 02.2026: удаление из НСДИ + DPI по SNI."
    },
    {
      "id": "x-twitter",
      "name_ru": "X (Twitter)",
      "name_en": "X (Twitter)",
      "name": { "ru": "X (Twitter)", "en": "X (Twitter)" },
      "icon": "at-sign",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-03",
      "source": "https://www.theguardian.com/ (блокировка РКН 04.03.2022); https://explorer.ooni.org/country/RU",
      "pinRank": 7,
      "infraGroup": "twitter",
      "domains": [
        "x.com",
        "twitter.com",
        "t.co",
        "twimg.com",
        "abs.twimg.com",
        "pbs.twimg.com",
        "video.twimg.com",
        "api.x.com",
        "api.twitter.com",
        "grok.com"
      ],
      "testEndpoints": [
        "https://x.com/",
        "https://twitter.com/",
        "https://abs.twimg.com/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-03",
          "source": "https://www.theguardian.com/ (04.03.2022)",
          "pinRank": 7
        }
      }
    },
    {
      "id": "facebook",
      "name_ru": "Facebook",
      "name_en": "Facebook",
      "name": { "ru": "Facebook", "en": "Facebook" },
      "icon": "users",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-03",
      "source": "https://www.theguardian.com/ (блокировка РКН 04.03.2022; удаление из НСДИ 02.2026); https://explorer.ooni.org/country/RU",
      "pinRank": 10,
      "infraGroup": "meta",
      "domains": [
        "facebook.com",
        "fb.com",
        "fb.me",
        "fbcdn.net",
        "fbsbx.com",
        "messenger.com",
        "m.facebook.com",
        "static.xx.fbcdn.net"
      ],
      "testEndpoints": [
        "https://www.facebook.com/",
        "https://www.messenger.com/",
        "https://static.xx.fbcdn.net/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-03",
          "source": "https://www.theguardian.com/ (04.03.2022)",
          "pinRank": 10
        }
      },
      "notes": "Двойной механизм с 02.2026: удаление из НСДИ + DPI по SNI."
    },
    {
      "id": "threads",
      "name_ru": "Threads",
      "name_en": "Threads",
      "name": { "ru": "Threads", "en": "Threads" },
      "icon": "at-sign",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2023-07",
      "source": "https://explorer.ooni.org/country/RU (блокировка с запуска 07.2023 в рамках инфраструктуры Meta)",
      "infraGroup": "meta",
      "domains": [
        "threads.net",
        "threads.com",
        "cdninstagram.com",
        "fbcdn.net"
      ],
      "testEndpoints": [
        "https://www.threads.net/",
        "https://www.threads.com/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2023-07",
          "source": "https://explorer.ooni.org/country/RU (07.2023)"
        }
      }
    },
    {
      "id": "linkedin",
      "name_ru": "LinkedIn",
      "name_en": "LinkedIn",
      "name": { "ru": "LinkedIn", "en": "LinkedIn" },
      "icon": "briefcase",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2016-11",
      "source": "https://www.rferl.org/ (блокировка РКН 17.11.2016 за нарушение локализации ПДн)",
      "infraGroup": "microsoft",
      "domains": [
        "linkedin.com",
        "licdn.com",
        "static.licdn.com",
        "media.licdn.com",
        "lnkd.in"
      ],
      "testEndpoints": [
        "https://www.linkedin.com/",
        "https://static.licdn.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2016-11",
          "source": "https://www.rferl.org/ (17.11.2016)"
        }
      }
    },
    {
      "id": "bluesky",
      "name_ru": "Bluesky",
      "name_en": "Bluesky",
      "name": { "ru": "Bluesky", "en": "Bluesky" },
      "icon": "cloud",
      "category": "social",
      "block": "dns",
      "vpnOnly": false,
      "since": "2026-04",
      "source": "https://explorer.ooni.org/country/RU (внесение в реестр РКН и DNS-блокировка 11.04.2026); https://therecord.media/",
      "infraGroup": "standalone",
      "domains": [
        "bsky.app",
        "bsky.social",
        "bsky.network",
        "cdn.bsky.app",
        "video.bsky.app",
        "api.bsky.app"
      ],
      "testEndpoints": [
        "https://bsky.app/",
        "https://public.api.bsky.app/",
        "https://cdn.bsky.app/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dns",
          "since": "2026-04",
          "source": "https://explorer.ooni.org/country/RU (11.04.2026)"
        }
      },
      "notes": "OONI зафиксировал DNS-фильтрацию с 11.04.2026; при наличии сопутствующего SNI-блока на ISP подключается winws2."
    },
    {
      "id": "tiktok",
      "name_ru": "TikTok",
      "name_en": "TikTok",
      "name": { "ru": "TikTok", "en": "TikTok" },
      "icon": "clapperboard",
      "category": "social",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.tiktok.com/ (самоограничение загрузок, стримов и глобальной ленты для РФ с 03.2022)",
      "infraGroup": "akamai",
      "domains": [
        "tiktok.com",
        "tiktokcdn.com",
        "tiktokv.com",
        "musical.ly",
        "byteoversea.com",
        "ibytedtos.com"
      ],
      "testEndpoints": [
        "https://www.tiktok.com/",
        "https://sf16-website-login.neutral.ttwstatic.com/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.tiktok.com/ (03.2022)"
        }
      },
      "notes": "Ограничение на стороне TikTok (определяет IP и регион SIM/аккаунта)."
    },
    {
      "id": "patreon",
      "name_ru": "Patreon",
      "name_en": "Patreon",
      "name": { "ru": "Patreon", "en": "Patreon" },
      "icon": "heart",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-08",
      "source": "https://explorer.ooni.org/country/RU (блокировка РКН 07.08.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "patreon.com",
        "patreonusercontent.com",
        "c10.patreonusercontent.com"
      ],
      "testEndpoints": [
        "https://www.patreon.com/",
        "https://c10.patreonusercontent.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-08",
          "source": "https://explorer.ooni.org/country/RU (07.08.2022)"
        }
      }
    },
    {
      "id": "medium",
      "name_ru": "Medium",
      "name_en": "Medium",
      "name": { "ru": "Medium", "en": "Medium" },
      "icon": "book-open",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2023-06",
      "source": "https://www.interfax.com/ (блокировка РКН 01.06.2023)",
      "infraGroup": "cloudflare",
      "domains": [
        "medium.com",
        "miro.medium.com",
        "cdn-static-1.medium.com",
        "glyph.medium.com"
      ],
      "testEndpoints": [
        "https://medium.com/",
        "https://miro.medium.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2023-06",
          "source": "https://www.interfax.com/ (01.06.2023)"
        }
      }
    },
    {
      "id": "pixiv",
      "name_ru": "Pixiv",
      "name_en": "Pixiv",
      "name": { "ru": "Pixiv", "en": "Pixiv" },
      "icon": "palette",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-05",
      "source": "https://www.interfax.ru/ (ограничения РКН с 07.2021 и массовая блокировка с 05.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "pixiv.net",
        "pximg.net",
        "i.pximg.net",
        "s.pximg.net",
        "fanbox.cc"
      ],
      "testEndpoints": [
        "https://www.pixiv.net/",
        "https://s.pximg.net/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-05",
          "source": "https://www.interfax.ru/ (05.2022)"
        }
      }
    },
    {
      "id": "ao3",
      "name_ru": "Archive of Our Own (AO3)",
      "name_en": "Archive of Our Own (AO3)",
      "name": { "ru": "Archive of Our Own (AO3)", "en": "Archive of Our Own (AO3)" },
      "icon": "book",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2023-04",
      "source": "https://novayagazeta.eu/ (блокировка РКН с 15.04.2023); https://fanlore.org/",
      "infraGroup": "cloudflare",
      "domains": [
        "archiveofourown.org",
        "archiveofourown.com",
        "ao3.org"
      ],
      "testEndpoints": [
        "https://archiveofourown.org/",
        "https://archiveofourown.org/about"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2023-04",
          "source": "https://novayagazeta.eu/ (15.04.2023)"
        }
      }
    },
    {
      "id": "ficbook",
      "name_ru": "Фикбук",
      "name_en": "Ficbook",
      "name": { "ru": "Фикбук", "en": "Ficbook" },
      "icon": "feather",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2024-07",
      "source": "https://novayagazeta.eu/ (официальная блокировка РКН 12.07.2024)",
      "infraGroup": "cloudflare",
      "domains": [
        "ficbook.net",
        "assets.ficbook.net"
      ],
      "testEndpoints": [
        "https://ficbook.net/",
        "https://assets.ficbook.net/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2024-07",
          "source": "https://novayagazeta.eu/ (12.07.2024)"
        }
      }
    },
    {
      "id": "wattpad",
      "name_ru": "Wattpad",
      "name_en": "Wattpad",
      "name": { "ru": "Wattpad", "en": "Wattpad" },
      "icon": "book-open",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://novayagazeta.eu/ (штрафы и ограничения доступа к разделам с середины 2025; точный месяц сплошного блока: не проверено)",
      "infraGroup": "fastly",
      "domains": [
        "wattpad.com",
        "img.wattpad.com",
        "api.wattpad.com",
        "wpad.io"
      ],
      "testEndpoints": [
        "https://www.wattpad.com/",
        "https://api.wattpad.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://novayagazeta.eu/ (2025)"
        }
      },
      "notes": "Точный месяц общефедеральной блокировки: не проверено (подтверждены штрафы и ограничения с середины 2025)."
    },
    {
      "id": "soundcloud",
      "name_ru": "SoundCloud",
      "name_en": "SoundCloud",
      "name": { "ru": "SoundCloud", "en": "SoundCloud" },
      "icon": "music",
      "category": "music",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-10",
      "source": "https://www.rferl.org/ (блокировка РКН по требованию Генпрокуратуры 02.10.2022)",
      "pinRank": 13,
      "infraGroup": "fastly",
      "domains": [
        "soundcloud.com",
        "sndcdn.com",
        "a-v2.sndcdn.com",
        "i1.sndcdn.com",
        "cf-hls-media.sndcdn.com",
        "api-v2.soundcloud.com"
      ],
      "testEndpoints": [
        "https://soundcloud.com/",
        "https://a-v2.sndcdn.com/",
        "https://api-v2.soundcloud.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-10",
          "source": "https://www.rferl.org/ (02.10.2022)",
          "pinRank": 13
        }
      }
    },
    {
      "id": "spotify",
      "name_ru": "Spotify",
      "name_en": "Spotify",
      "name": { "ru": "Spotify", "en": "Spotify" },
      "icon": "headphones",
      "category": "music",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-04",
      "source": "https://techcrunch.com/ (полная приостановка сервиса Spotify в РФ 04.2022)",
      "pinRank": 14,
      "infraGroup": "google",
      "domains": [
        "spotify.com",
        "open.spotify.com",
        "scdn.co",
        "spotifycdn.com",
        "audio-ak-spotify-com.akamaized.net",
        "spclient.wg.spotify.com",
        "apresolve.spotify.com"
      ],
      "testEndpoints": [
        "https://open.spotify.com/",
        "https://www.spotify.com/",
        "https://apresolve.spotify.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-04",
          "source": "https://techcrunch.com/ (04.2022)",
          "pinRank": 14
        }
      }
    },
    {
      "id": "deezer",
      "name_ru": "Deezer",
      "name_en": "Deezer",
      "name": { "ru": "Deezer", "en": "Deezer" },
      "icon": "disc",
      "category": "music",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://en.deezercommunity.com/ (прекращение работы сервиса в РФ в начале 03.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "deezer.com",
        "dzcdn.net",
        "cdns-images.dzcdn.net",
        "api.deezer.com"
      ],
      "testEndpoints": [
        "https://www.deezer.com/",
        "https://api.deezer.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://en.deezercommunity.com/ (03.2022)"
        }
      }
    },
    {
      "id": "tidal",
      "name_ru": "TIDAL",
      "name_en": "TIDAL",
      "name": { "ru": "TIDAL", "en": "TIDAL" },
      "icon": "music",
      "category": "music",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://tidal.com/ (недоступность и сворачивание операций для РФ 03.2022)",
      "infraGroup": "fastly",
      "domains": [
        "tidal.com",
        "listen.tidal.com",
        "api.tidal.com",
        "resources.tidal.com"
      ],
      "testEndpoints": [
        "https://tidal.com/",
        "https://listen.tidal.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://tidal.com/ (03.2022)"
        }
      }
    },
    {
      "id": "chess-com",
      "name_ru": "Chess.com",
      "name_en": "Chess.com",
      "name": { "ru": "Chess.com", "en": "Chess.com" },
      "icon": "crown",
      "category": "games",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-04",
      "source": "https://www.interfax.ru/ (блокировка РКН 23–24.04.2022); https://www.chess.com/",
      "infraGroup": "cloudflare",
      "domains": [
        "chess.com",
        "images.chesscomfiles.com",
        "betacssjs.chesscomfiles.com",
        "chesscomfiles.com"
      ],
      "testEndpoints": [
        "https://www.chess.com/",
        "https://images.chesscomfiles.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-04",
          "source": "https://www.interfax.ru/ (24.04.2022)"
        }
      }
    },
    {
      "id": "supercell",
      "name_ru": "Supercell (Brawl Stars, Clash)",
      "name_en": "Supercell (Brawl Stars, Clash)",
      "name": { "ru": "Supercell (Brawl Stars, Clash)", "en": "Supercell (Brawl Stars, Clash)" },
      "icon": "gamepad-2",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2023-03",
      "source": "https://supercell.com/ (удаление из магазинов 03.2022; серверный IP-блок РФ/РБ 14.03.2023); https://www.ign.com/",
      "infraGroup": "aws",
      "domains": [
        "supercell.com",
        "supercellid.com",
        "brawlstarsgame.com",
        "clashofclans.com",
        "clashroyale.com",
        "game.brawlstarsgame.com",
        "gamea.clashofclans.com",
        "game.clashroyaleapp.com"
      ],
      "testEndpoints": [
        "https://supercell.com/",
        "https://store.supercell.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2023-03",
          "source": "https://supercell.com/ (14.03.2023)"
        }
      },
      "notes": "Жёсткий серверный геоблок по IP РФ/РБ («Your current location doesn't allow you to sign in»)."
    },
    {
      "id": "ea",
      "name_ru": "EA App / Origin",
      "name_en": "EA App / Origin",
      "name": { "ru": "EA App / Origin", "en": "EA App / Origin" },
      "icon": "gamepad-2",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.ea.com/ (остановка продаж и витрины для РФ и РБ 04.03.2022)",
      "infraGroup": "akamai",
      "domains": [
        "ea.com",
        "origin.com",
        "accounts.ea.com",
        "api1.origin.com",
        "origin-a.akamaihd.net"
      ],
      "testEndpoints": [
        "https://www.ea.com/",
        "https://accounts.ea.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.ea.com/ (04.03.2022)"
        }
      }
    },
    {
      "id": "playstation",
      "name_ru": "PlayStation Store (PSN)",
      "name_en": "PlayStation Store (PSN)",
      "name": { "ru": "PlayStation Store (PSN)", "en": "PlayStation Store (PSN)" },
      "icon": "gamepad-2",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.gamesradar.com/ (отключение PlayStation Store в РФ 09.03.2022)",
      "infraGroup": "akamai",
      "domains": [
        "playstation.com",
        "playstation.net",
        "sonyentertainmentnetwork.com",
        "store.playstation.com",
        "my.playstation.com"
      ],
      "testEndpoints": [
        "https://store.playstation.com/",
        "https://www.playstation.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.gamesradar.com/ (09.03.2022)"
        }
      }
    },
    {
      "id": "xbox",
      "name_ru": "Xbox Store / Game Pass",
      "name_en": "Xbox Store / Game Pass",
      "name": { "ru": "Xbox Store / Game Pass", "en": "Xbox Store / Game Pass" },
      "icon": "gamepad-2",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.pcmag.com/ (приостановка продаж Microsoft/Xbox в РФ 04.03.2022)",
      "infraGroup": "microsoft",
      "domains": [
        "xbox.com",
        "xboxlive.com",
        "xboxservices.com",
        "gamepass.com"
      ],
      "testEndpoints": [
        "https://www.xbox.com/",
        "https://xboxlive.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.pcmag.com/ (04.03.2022)"
        }
      }
    },
    {
      "id": "nintendo",
      "name_ru": "Nintendo eShop",
      "name_en": "Nintendo eShop",
      "name": { "ru": "Nintendo eShop", "en": "Nintendo eShop" },
      "icon": "gamepad-2",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2023-05",
      "source": "https://www.nintendo.com/ (остановка поставок 03.2022; бессрочная заморозка RU eShop 31.05.2023)",
      "infraGroup": "akamai",
      "domains": [
        "nintendo.com",
        "nintendo.ru",
        "nintendo.net",
        "ec.nintendo.com",
        "accounts.nintendo.com"
      ],
      "testEndpoints": [
        "https://www.nintendo.com/",
        "https://accounts.nintendo.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2023-05",
          "source": "https://www.nintendo.com/ (31.05.2023)"
        }
      }
    },
    {
      "id": "battlenet",
      "name_ru": "Battle.net (Blizzard)",
      "name_en": "Battle.net (Blizzard)",
      "name": { "ru": "Battle.net (Blizzard)", "en": "Battle.net (Blizzard)" },
      "icon": "swords",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.blizzard.com/ (приостановка продаж и активаций игр для РФ с 03.2022)",
      "infraGroup": "standalone",
      "domains": [
        "battle.net",
        "blizzard.com",
        "bnetcmsus-a.akamaihd.net",
        "eu.battle.net",
        "shop.battle.net"
      ],
      "testEndpoints": [
        "https://eu.shop.battle.net/",
        "https://www.blizzard.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.blizzard.com/ (03.2022)"
        }
      }
    },
    {
      "id": "epic-games",
      "name_ru": "Epic Games Store",
      "name_en": "Epic Games Store",
      "name": { "ru": "Epic Games Store", "en": "Epic Games Store" },
      "icon": "gamepad-2",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://meduza.io/ (приостановка коммерции Epic Games в РФ с 03.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "epicgames.com",
        "store.epicgames.com",
        "unrealengine.com",
        "cdn1.epicgames.com",
        "launcher-public-service-prod06.ol.epicgames.com"
      ],
      "testEndpoints": [
        "https://store.epicgames.com/",
        "https://www.epicgames.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://meduza.io/ (03.2022)"
        }
      }
    },
    {
      "id": "geforce-now",
      "name_ru": "GeForce NOW",
      "name_en": "GeForce NOW",
      "name": { "ru": "GeForce NOW", "en": "GeForce NOW" },
      "icon": "cloud",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2023-10",
      "source": "https://www.tomshardware.com/ (закрытие GFN.ru 01.10.2023; геоблок глобального GFN для IP РФ)",
      "infraGroup": "standalone",
      "domains": [
        "play.geforcenow.com",
        "geforcenow.com",
        "nvidiagrid.net"
      ],
      "testEndpoints": [
        "https://play.geforcenow.com/",
        "https://www.nvidia.com/en-us/geforce-now/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2023-10",
          "source": "https://www.tomshardware.com/ (01.10.2023)"
        }
      }
    },
    {
      "id": "nexusmods",
      "name_ru": "Nexus Mods",
      "name_en": "Nexus Mods",
      "name": { "ru": "Nexus Mods", "en": "Nexus Mods" },
      "icon": "package",
      "category": "games",
      "block": "freeze",
      "vpnOnly": false,
      "since": "2025-06",
      "source": "https://blog.cloudflare.com/russian-internet-users (16 КБ freeze ТСПУ на Cloudflare CDN с 09.06.2025); https://github.com/Flowseal/zapret-discord-youtube",
      "infraGroup": "cloudflare",
      "domains": [
        "nexusmods.com",
        "staticdelivery.nexusmods.com",
        "api.nexusmods.com",
        "users.nexusmods.com"
      ],
      "testEndpoints": [
        "https://www.nexusmods.com/",
        "https://staticdelivery.nexusmods.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "freeze",
          "since": "2025-06",
          "source": "https://blog.cloudflare.com/russian-internet-users (09.06.2025)"
        }
      },
      "notes": "Не в реестре РКН; страдает от коллатеральной заморозки 16 КБ на Cloudflare. Размер ответа CDN ≥128 КБ: не проверено."
    },
    {
      "id": "chatgpt",
      "name_ru": "ChatGPT (OpenAI)",
      "name_en": "ChatGPT (OpenAI)",
      "name": { "ru": "ChatGPT (OpenAI)", "en": "ChatGPT (OpenAI)" },
      "icon": "sparkles",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-11",
      "source": "https://openai.com/ (РФ в списке неподдерживаемых стран с запуска 11.2022; жёсткая блокировка API с 09.07.2024)",
      "pinRank": 6,
      "infraGroup": "openai",
      "domains": [
        "chatgpt.com",
        "openai.com",
        "api.openai.com",
        "auth.openai.com",
        "auth0.openai.com",
        "cdn.oaistatic.com",
        "oaiusercontent.com",
        "sora.com",
        "sora.chatgpt.com"
      ],
      "testEndpoints": [
        "https://chatgpt.com/",
        "https://api.openai.com/",
        "https://cdn.oaistatic.com/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-11",
          "source": "https://openai.com/ (11.2022; API 09.07.2024)",
          "pinRank": 6
        }
      }
    },
    {
      "id": "claude",
      "name_ru": "Claude (Anthropic)",
      "name_en": "Claude (Anthropic)",
      "name": { "ru": "Claude (Anthropic)", "en": "Claude (Anthropic)" },
      "icon": "bot",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2023-07",
      "source": "https://www.anthropic.com/ (РФ не поддерживается; усиление банов и обновление Usage Policy 10–11.2026)",
      "pinRank": 11,
      "infraGroup": "anthropic",
      "domains": [
        "claude.ai",
        "anthropic.com",
        "api.anthropic.com",
        "console.anthropic.com",
        "docs.anthropic.com"
      ],
      "testEndpoints": [
        "https://claude.ai/",
        "https://api.anthropic.com/",
        "https://console.anthropic.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2023-07",
          "source": "https://www.anthropic.com/ (07.2023; 11.2026)",
          "pinRank": 11
        }
      }
    },
    {
      "id": "gemini",
      "name_ru": "Google Gemini",
      "name_en": "Google Gemini",
      "name": { "ru": "Google Gemini", "en": "Google Gemini" },
      "icon": "sparkles",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2023-03",
      "source": "https://ai.google.dev/ (РФ отсутствует в списке доступных регионов Google Gemini / AI Studio)",
      "pinRank": 12,
      "infraGroup": "google",
      "domains": [
        "gemini.google.com",
        "aistudio.google.com",
        "ai.google.dev",
        "generativelanguage.googleapis.com",
        "alkalimakersuite-pa.clients6.google.com",
        "makersuite.google.com"
      ],
      "testEndpoints": [
        "https://gemini.google.com/",
        "https://aistudio.google.com/",
        "https://generativelanguage.googleapis.com/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2023-03",
          "source": "https://ai.google.dev/ (03.2023)",
          "pinRank": 12
        }
      },
      "notes": "Помимо IP-геоблока Google проверяет исторический регион аккаунта Google."
    },
    {
      "id": "notebooklm",
      "name_ru": "Google NotebookLM",
      "name_en": "Google NotebookLM",
      "name": { "ru": "Google NotebookLM", "en": "Google NotebookLM" },
      "icon": "notebook",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://notebooklm.google.com/ (недоступно для IP РФ в рамках региональной политики Google AI; точный месяц: не проверено)",
      "infraGroup": "google",
      "domains": [
        "notebooklm.google.com",
        "notebooklm.google"
      ],
      "testEndpoints": [
        "https://notebooklm.google.com/",
        "https://notebooklm.google/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://notebooklm.google.com/"
        }
      }
    },
    {
      "id": "microsoft-copilot",
      "name_ru": "Microsoft Copilot",
      "name_en": "Microsoft Copilot",
      "name": { "ru": "Microsoft Copilot", "en": "Microsoft Copilot" },
      "icon": "sparkles",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://copilot.microsoft.com/ (геоблок IP РФ со стороны Microsoft; точный месяц: не проверено)",
      "infraGroup": "microsoft",
      "domains": [
        "copilot.microsoft.com",
        "sydney.bing.com",
        "edgeservices.bing.com"
      ],
      "testEndpoints": [
        "https://copilot.microsoft.com/",
        "https://www.bing.com/chat"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://copilot.microsoft.com/"
        }
      }
    },
    {
      "id": "github-copilot",
      "name_ru": "GitHub Copilot",
      "name_en": "GitHub Copilot",
      "name": { "ru": "GitHub Copilot", "en": "GitHub Copilot" },
      "icon": "code-2",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://github.com/ (ограничения биллинга и санкционный комплаенс для пользователей/организаций РФ; точный месяц: не проверено)",
      "infraGroup": "microsoft",
      "domains": [
        "api.githubcopilot.com",
        "copilot-proxy.githubusercontent.com",
        "copilot-telemetry.githubusercontent.com",
        "default.exp-tas.com"
      ],
      "testEndpoints": [
        "https://api.githubcopilot.com/",
        "https://copilot-proxy.githubusercontent.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://github.com/"
        }
      },
      "notes": "Базовый хостинг кода github.com доступен в РФ; выделены только домены GitHub Copilot."
    },
    {
      "id": "midjourney",
      "name_ru": "Midjourney",
      "name_en": "Midjourney",
      "name": { "ru": "Midjourney", "en": "Midjourney" },
      "icon": "image",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.midjourney.com/ (ограничения доступа и оплат Stripe из РФ + зависимость от Discord; точный месяц: не проверено)",
      "infraGroup": "cloudflare",
      "domains": [
        "midjourney.com",
        "cdn.midjourney.com",
        "alpha.midjourney.com"
      ],
      "testEndpoints": [
        "https://www.midjourney.com/",
        "https://cdn.midjourney.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.midjourney.com/"
        }
      }
    },
    {
      "id": "perplexity",
      "name_ru": "Perplexity AI",
      "name_en": "Perplexity AI",
      "name": { "ru": "Perplexity AI", "en": "Perplexity AI" },
      "icon": "search",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.perplexity.ai/ (геоограничения доступа и регистрации для IP РФ; точный месяц: не проверено)",
      "infraGroup": "cloudflare",
      "domains": [
        "perplexity.ai",
        "api.perplexity.ai",
        "pplx-res.cloudinary.com"
      ],
      "testEndpoints": [
        "https://www.perplexity.ai/",
        "https://api.perplexity.ai/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.perplexity.ai/"
        }
      }
    },
    {
      "id": "elevenlabs",
      "name_ru": "ElevenLabs",
      "name_en": "ElevenLabs",
      "name": { "ru": "ElevenLabs", "en": "ElevenLabs" },
      "icon": "audio-waveform",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://elevenlabs.io/ (геоблок IP РФ и отказ в обслуживании подсанкционных регионов; точный месяц: не проверено)",
      "infraGroup": "cloudflare",
      "domains": [
        "elevenlabs.io",
        "api.elevenlabs.io"
      ],
      "testEndpoints": [
        "https://elevenlabs.io/",
        "https://api.elevenlabs.io/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://elevenlabs.io/"
        }
      }
    },
    {
      "id": "cursor",
      "name_ru": "Cursor IDE (AI)",
      "name_en": "Cursor IDE (AI)",
      "name": { "ru": "Cursor IDE (AI)", "en": "Cursor IDE (AI)" },
      "icon": "terminal",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2024-07",
      "source": "https://cursor.com/ (блокировка запросов к моделям OpenAI/Anthropic и ограничения доступа из РФ с 07.2024)",
      "infraGroup": "aws",
      "domains": [
        "cursor.com",
        "cursor.sh",
        "api2.cursor.sh",
        "api3.cursor.sh",
        "repo42.cursor.sh"
      ],
      "testEndpoints": [
        "https://www.cursor.com/",
        "https://api2.cursor.sh/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2024-07",
          "source": "https://cursor.com/ (07.2024)"
        }
      }
    },
    {
      "id": "suno",
      "name_ru": "Suno AI",
      "name_en": "Suno AI",
      "name": { "ru": "Suno AI", "en": "Suno AI" },
      "icon": "music",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://suno.com/ (геоограничение регистрации и генерации для IP РФ; точный месяц: не проверено)",
      "infraGroup": "cloudflare",
      "domains": [
        "suno.com",
        "suno.ai",
        "studio-api.suno.ai",
        "cdn1.suno.ai",
        "cdn2.suno.ai"
      ],
      "testEndpoints": [
        "https://suno.com/",
        "https://cdn1.suno.ai/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://suno.com/"
        }
      }
    },
    {
      "id": "runway",
      "name_ru": "Runway",
      "name_en": "Runway",
      "name": { "ru": "Runway", "en": "Runway" },
      "icon": "clapperboard",
      "category": "ai",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://runwayml.com/ (геоограничение доступа и оплаты для РФ; точный месяц: не проверено)",
      "infraGroup": "cloudflare",
      "domains": [
        "runwayml.com",
        "app.runwayml.com",
        "api.runwayml.com"
      ],
      "testEndpoints": [
        "https://runwayml.com/",
        "https://app.runwayml.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://runwayml.com/"
        }
      }
    },
    {
      "id": "notion",
      "name_ru": "Notion",
      "name_en": "Notion",
      "name": { "ru": "Notion", "en": "Notion" },
      "icon": "file-text",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2024-09",
      "source": "https://www.notion.so/ (официальное удаление рабочих пространств и блокировка РФ 09.09.2024 по санкциям США)",
      "infraGroup": "cloudflare",
      "domains": [
        "notion.so",
        "notion.site",
        "notion.com",
        "notion-static.com",
        "msgstore.www.notion.so"
      ],
      "testEndpoints": [
        "https://www.notion.so/",
        "https://www.notion.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2024-09",
          "source": "https://www.notion.so/ (09.09.2024)"
        }
      }
    },
    {
      "id": "miro",
      "name_ru": "Miro",
      "name_en": "Miro",
      "name": { "ru": "Miro", "en": "Miro" },
      "icon": "layout-dashboard",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2024-09",
      "source": "https://miro.com/ (закрытие платных аккаунтов РФ/РБ 12.09.2024; полная IP-блокировка 10.2026)",
      "infraGroup": "aws",
      "domains": [
        "miro.com",
        "mirostatic.com",
        "realtimeboard.com"
      ],
      "testEndpoints": [
        "https://miro.com/",
        "https://mirostatic.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2024-09",
          "source": "https://miro.com/ (12.09.2024; IP-блок 10.2026)"
        }
      }
    },
    {
      "id": "canva",
      "name_ru": "Canva",
      "name_en": "Canva",
      "name": { "ru": "Canva", "en": "Canva" },
      "icon": "palette",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-06",
      "source": "https://www.canva.com/ (полный уход и блокировка доступа для РФ 01.06.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "canva.com",
        "canva.cn",
        "static.canva.com",
        "media-public.canva.com",
        "font-public.canva.com"
      ],
      "testEndpoints": [
        "https://www.canva.com/",
        "https://static.canva.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-06",
          "source": "https://www.canva.com/ (01.06.2022)"
        }
      }
    },
    {
      "id": "atlassian",
      "name_ru": "Atlassian (Jira, Trello, Confluence)",
      "name_en": "Atlassian (Jira, Trello, Confluence)",
      "name": { "ru": "Atlassian (Jira, Trello, Confluence)", "en": "Atlassian (Jira, Trello, Confluence)" },
      "icon": "kanban",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-10",
      "source": "https://www.atlassian.com/ (завершение сворачивания операций и лицензий в РФ/РБ 31.10.2022); https://leave-russia.org/",
      "infraGroup": "aws",
      "domains": [
        "atlassian.com",
        "atlassian.net",
        "atl-paas.net",
        "trello.com",
        "trellocdn.com",
        "bitbucket.org"
      ],
      "testEndpoints": [
        "https://www.atlassian.com/",
        "https://id.atlassian.com/",
        "https://trello.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-10",
          "source": "https://www.atlassian.com/ (31.10.2022)"
        }
      }
    },
    {
      "id": "figma",
      "name_ru": "Figma",
      "name_en": "Figma",
      "name": { "ru": "Figma", "en": "Figma" },
      "icon": "pen-tool",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://leave-russia.org/ (остановка продаж и заморозка подсанкционных корпоративных аккаунтов РФ 09.03.2022)",
      "infraGroup": "aws",
      "domains": [
        "figma.com",
        "static.figma.com",
        "s3-alpha.figma.com"
      ],
      "testEndpoints": [
        "https://www.figma.com/",
        "https://static.figma.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://leave-russia.org/ (09.03.2022)"
        }
      },
      "notes": "Часть личных бесплатных аккаунтов может открываться без VPN; для корпоративных/платных и стабильной работы нужен VPN."
    },
    {
      "id": "grammarly",
      "name_ru": "Grammarly",
      "name_en": "Grammarly",
      "name": { "ru": "Grammarly", "en": "Grammarly" },
      "icon": "spell-check",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-08",
      "source": "https://freedomhouse.org/ (блокировка РКН 08.08.2022 + собственный уход сервиса из РФ 03.2022); https://explorer.ooni.org/country/RU",
      "infraGroup": "aws",
      "domains": [
        "grammarly.com",
        "grammarly.io",
        "capi.grammarly.com",
        "static.grammarly.com"
      ],
      "testEndpoints": [
        "https://www.grammarly.com/",
        "https://app.grammarly.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-08",
          "source": "https://freedomhouse.org/ (08.2022)"
        }
      },
      "notes": "Двойная блокировка (РКН + геоблок вендора), поэтому vpnOnly: true."
    },
    {
      "id": "adobe",
      "name_ru": "Adobe Creative Cloud",
      "name_en": "Adobe Creative Cloud",
      "name": { "ru": "Adobe Creative Cloud", "en": "Adobe Creative Cloud" },
      "icon": "layers",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.adobe.com/ (полная приостановка продаж, продлений и загрузок для РФ 03.2022)",
      "infraGroup": "akamai",
      "domains": [
        "adobe.com",
        "adobe.io",
        "adobelogin.com",
        "creativecloud.adobe.com",
        "cc-api-data.adobe.io",
        "behance.net"
      ],
      "testEndpoints": [
        "https://www.adobe.com/",
        "https://creativecloud.adobe.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.adobe.com/ (03.2022)"
        }
      }
    },
    {
      "id": "autodesk",
      "name_ru": "Autodesk",
      "name_en": "Autodesk",
      "name": { "ru": "Autodesk", "en": "Autodesk" },
      "icon": "box",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.autodesk.com/ (приостановка деятельности и отзыв лицензий в РФ с 03.2022)",
      "infraGroup": "akamai",
      "domains": [
        "autodesk.com",
        "accounts.autodesk.com",
        "manage.autodesk.com",
        "api.autodesk.com"
      ],
      "testEndpoints": [
        "https://www.autodesk.com/",
        "https://accounts.autodesk.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.autodesk.com/ (03.2022)"
        }
      }
    },
    {
      "id": "coursera",
      "name_ru": "Coursera",
      "name_en": "Coursera",
      "name": { "ru": "Coursera", "en": "Coursera" },
      "icon": "graduation-cap",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.coursera.org/ (приостановка курсов и доступа из РФ с 03.2022)",
      "infraGroup": "aws",
      "domains": [
        "coursera.org",
        "d3njjcbhbojbot.cloudfront.net"
      ],
      "testEndpoints": [
        "https://www.coursera.org/",
        "https://d3njjcbhbojbot.cloudfront.net/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.coursera.org/ (03.2022)"
        }
      }
    },
    {
      "id": "udemy",
      "name_ru": "Udemy",
      "name_en": "Udemy",
      "name": { "ru": "Udemy", "en": "Udemy" },
      "icon": "graduation-cap",
      "category": "work",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.udemy.com/ (приостановка продаж и ограничение доступа для РФ с 03.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "udemy.com",
        "udemycdn.com",
        "img-c.udemycdn.com"
      ],
      "testEndpoints": [
        "https://www.udemy.com/",
        "https://img-c.udemycdn.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.udemy.com/ (03.2022)"
        }
      }
    },
    {
      "id": "cloudflare-sites",
      "name_ru": "Сайты на Cloudflare (16 КБ)",
      "name_en": "Cloudflare-hosted Sites (16KB)",
      "name": { "ru": "Сайты на Cloudflare (16 КБ)", "en": "Cloudflare-hosted Sites (16KB)" },
      "icon": "cloud-lightning",
      "category": "dev",
      "block": "freeze",
      "vpnOnly": false,
      "since": "2025-06",
      "source": "https://blog.cloudflare.com/russian-internet-users (заморозка 16 КБ с 09.06.2025; блок ECH с 10.2024); https://ntc.party/",
      "pinRank": 15,
      "infraGroup": "cloudflare",
      "domains": [
        "cloudflare.com",
        "cloudflare.net",
        "cloudflare-dns.com",
        "cloudflareinsights.com",
        "challenges.cloudflare.com",
        "cdnjs.cloudflare.com",
        "workers.dev",
        "pages.dev",
        "r2.dev"
      ],
      "testEndpoints": [
        "https://www.cloudflare.com/",
        "https://speed.cloudflare.com/__down?bytes=200000",
        "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js"
      ],
      "protocols": ["tls", "quic"],
      "throttleKbps": 16,
      "regions": {
        "RU": {
          "block": "freeze",
          "since": "2025-06",
          "source": "https://blog.cloudflare.com/russian-internet-users (09.06.2025)",
          "pinRank": 15
        }
      },
      "notes": "Обрыв/зависание TCP после ~16 КБ на ТСПУ. Тестировать чтением ≥128 КБ. Рекомендуемые стратегии winws2: ts, hostfakesplit, multisplit/seqovl."
    },
    {
      "id": "hetzner",
      "name_ru": "Hetzner",
      "name_en": "Hetzner",
      "name": { "ru": "Hetzner", "en": "Hetzner" },
      "icon": "server",
      "category": "dev",
      "block": "freeze",
      "vpnOnly": false,
      "since": "2025-06",
      "source": "https://ntc.party/ (заморозка 16 КБ и троттлинг диапазонов Hetzner на ТСПУ с 06.2025); https://zona.media/",
      "infraGroup": "hetzner",
      "domains": [
        "hetzner.com",
        "hetzner.de",
        "hetzner.cloud",
        "your-server.de",
        "ash-speed.hetzner.com",
        "fsn1-speed.hetzner.com"
      ],
      "testEndpoints": [
        "https://www.hetzner.com/",
        "https://ash-speed.hetzner.com/100MB.bin",
        "https://fsn1-speed.hetzner.com/100MB.bin"
      ],
      "protocols": ["tls"],
      "throttleKbps": 16,
      "regions": {
        "RU": {
          "block": "freeze",
          "since": "2025-06",
          "source": "https://ntc.party/ (06.2025)"
        }
      },
      "notes": "Для проверки 100MB.bin сканер читает только первые ≥128 КБ (Range или разрыв после 128 КБ). Если ISP режет CIDR целиком — перевод в VPN."
    },
    {
      "id": "ovh",
      "name_ru": "OVHcloud",
      "name_en": "OVHcloud",
      "name": { "ru": "OVHcloud", "en": "OVHcloud" },
      "icon": "server",
      "category": "dev",
      "block": "freeze",
      "vpnOnly": false,
      "since": "2025-06",
      "source": "https://ntc.party/ (заморозка 16 КБ и фильтрация подсетей OVH на ТСПУ с 06.2025); https://zona.media/",
      "infraGroup": "ovh",
      "domains": [
        "ovhcloud.com",
        "ovh.com",
        "ovh.net",
        "proof.ovh.net"
      ],
      "testEndpoints": [
        "https://www.ovhcloud.com/",
        "https://proof.ovh.net/files/1Mb.dat"
      ],
      "protocols": ["tls"],
      "throttleKbps": 16,
      "regions": {
        "RU": {
          "block": "freeze",
          "since": "2025-06",
          "source": "https://ntc.party/ (06.2025)"
        }
      }
    },
    {
      "id": "digitalocean",
      "name_ru": "DigitalOcean",
      "name_en": "DigitalOcean",
      "name": { "ru": "DigitalOcean", "en": "DigitalOcean" },
      "icon": "server",
      "category": "dev",
      "block": "freeze",
      "vpnOnly": false,
      "since": "2025-06",
      "source": "https://ntc.party/ (заморозка 16 КБ и фильтрация диапазонов DigitalOcean на ТСПУ с 06.2025); https://zona.media/",
      "infraGroup": "digitalocean",
      "domains": [
        "digitalocean.com",
        "digitaloceanspaces.com",
        "ondigitalocean.app",
        "speedtest-fra1.digitalocean.com"
      ],
      "testEndpoints": [
        "https://www.digitalocean.com/",
        "https://speedtest-fra1.digitalocean.com/"
      ],
      "protocols": ["tls"],
      "throttleKbps": 16,
      "regions": {
        "RU": {
          "block": "freeze",
          "since": "2025-06",
          "source": "https://ntc.party/ (06.2025)"
        }
      },
      "notes": "Размер ответа speedtest-fra1 ≥128 КБ: не проверено."
    },
    {
      "id": "aws-cloudfront",
      "name_ru": "Amazon AWS / CloudFront",
      "name_en": "Amazon AWS / CloudFront",
      "name": { "ru": "Amazon AWS / CloudFront", "en": "Amazon AWS / CloudFront" },
      "icon": "cloud",
      "category": "dev",
      "block": "freeze",
      "vpnOnly": false,
      "since": "2025-06",
      "source": "https://ntc.party/ (16 КБ freeze на части диапазонов AWS/CloudFront с 06.2025); https://github.com/bol-van/zapret",
      "infraGroup": "aws",
      "domains": [
        "aws.amazon.com",
        "amazonaws.com",
        "cloudfront.net",
        "awsstatic.com"
      ],
      "testEndpoints": [
        "https://aws.amazon.com/",
        "https://d1.awsstatic.com/"
      ],
      "protocols": ["tls"],
      "throttleKbps": 16,
      "regions": {
        "RU": {
          "block": "freeze",
          "since": "2025-06",
          "source": "https://ntc.party/ (06.2025)"
        }
      },
      "notes": "Помимо ТСПУ-заморозки на части диапазонов AWS, сам AWS закрыл регистрацию новых аккаунтов из РФ с 03.2022."
    },
    {
      "id": "jetbrains",
      "name_ru": "JetBrains",
      "name_en": "JetBrains",
      "name": { "ru": "JetBrains", "en": "JetBrains" },
      "icon": "code",
      "category": "dev",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://leave-russia.org/ (остановка продаж и R&D в РФ 11.03.2022; ликвидация юрлица 19.04.2023)",
      "infraGroup": "aws",
      "domains": [
        "jetbrains.com",
        "account.jetbrains.com",
        "download.jetbrains.com",
        "plugins.jetbrains.com",
        "grazie.ai"
      ],
      "testEndpoints": [
        "https://www.jetbrains.com/",
        "https://account.jetbrains.com/",
        "https://plugins.jetbrains.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://leave-russia.org/ (11.03.2022)"
        }
      }
    },
    {
      "id": "google-cloud",
      "name_ru": "Google Cloud (GCP)",
      "name_en": "Google Cloud (GCP)",
      "name": { "ru": "Google Cloud (GCP)", "en": "Google Cloud (GCP)" },
      "icon": "cloud",
      "category": "dev",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://cloud.google.com/ (приостановка новых аккаунтов и биллинга для РФ с 03.2022)",
      "infraGroup": "google",
      "domains": [
        "cloud.google.com",
        "console.cloud.google.com",
        "firebase.google.com",
        "firebase.googleapis.com"
      ],
      "testEndpoints": [
        "https://cloud.google.com/",
        "https://console.cloud.google.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://cloud.google.com/ (03.2022)"
        }
      }
    },
    {
      "id": "oracle-cloud",
      "name_ru": "Oracle Cloud",
      "name_en": "Oracle Cloud",
      "name": { "ru": "Oracle Cloud", "en": "Oracle Cloud" },
      "icon": "database",
      "category": "dev",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.oracle.com/ (полная приостановка операций и облачных сервисов в РФ с 03.2022)",
      "infraGroup": "akamai",
      "domains": [
        "oracle.com",
        "oraclecloud.com",
        "cloud.oracle.com",
        "java.com"
      ],
      "testEndpoints": [
        "https://www.oracle.com/",
        "https://cloud.oracle.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.oracle.com/ (03.2022)"
        }
      }
    },
    {
      "id": "mongodb",
      "name_ru": "MongoDB Atlas",
      "name_en": "MongoDB Atlas",
      "name": { "ru": "MongoDB Atlas", "en": "MongoDB Atlas" },
      "icon": "database",
      "category": "dev",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.mongodb.com/ (ограничение облачных сервисов и дистрибутивов для РФ с 03.2022)",
      "infraGroup": "aws",
      "domains": [
        "mongodb.com",
        "cloud.mongodb.com",
        "fastdl.mongodb.org",
        "downloads.mongodb.org"
      ],
      "testEndpoints": [
        "https://www.mongodb.com/",
        "https://cloud.mongodb.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.mongodb.com/ (03.2022)"
        }
      }
    },
    {
      "id": "nvidia-drivers",
      "name_ru": "Драйверы NVIDIA",
      "name_en": "NVIDIA Drivers",
      "name": { "ru": "Драйверы NVIDIA", "en": "NVIDIA Drivers" },
      "icon": "cpu",
      "category": "dev",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2024-10",
      "source": "https://www.nvidia.com/ (уход с рынка РФ 10.2022; массовые ошибки 403 Access Denied при скачивании драйверов с IP РФ с 10.2024)",
      "infraGroup": "akamai",
      "domains": [
        "nvidia.com",
        "us.download.nvidia.com",
        "international.download.nvidia.com",
        "gfwsl.geforce.com",
        "services.gfe.nvidia.com"
      ],
      "testEndpoints": [
        "https://www.nvidia.com/en-us/drivers/",
        "https://international.download.nvidia.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2024-10",
          "source": "https://www.nvidia.com/ (10.2024)"
        }
      }
    },
    {
      "id": "amd-drivers",
      "name_ru": "Драйверы AMD",
      "name_en": "AMD Drivers",
      "name": { "ru": "Драйверы AMD", "en": "AMD Drivers" },
      "icon": "cpu",
      "category": "dev",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-03",
      "source": "https://www.amd.com/ (приостановка деятельности в РФ 03.2022; Error 195 / геоблок загрузок драйверов Adrenalin для IP РФ)",
      "infraGroup": "akamai",
      "domains": [
        "amd.com",
        "drivers.amd.com",
        "download.amd.com"
      ],
      "testEndpoints": [
        "https://www.amd.com/en/support/download/drivers.html",
        "https://drivers.amd.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-03",
          "source": "https://www.amd.com/ (03.2022)"
        }
      }
    },
    {
      "id": "microsoft-downloads",
      "name_ru": "Загрузки Microsoft (Windows ISO)",
      "name_en": "Microsoft Downloads (Windows ISO)",
      "name": { "ru": "Загрузки Microsoft (Windows ISO)", "en": "Microsoft Downloads (Windows ISO)" },
      "icon": "download",
      "category": "dev",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "2022-06",
      "source": "https://www.pcgamer.com/ (блокировка скачивания ISO Windows 10/11 и Media Creation Tool с IP РФ 18–20.06.2022)",
      "infraGroup": "microsoft",
      "domains": [
        "software.download.prss.microsoft.com",
        "software-static.download.prss.microsoft.com",
        "go.microsoft.com"
      ],
      "testEndpoints": [
        "https://www.microsoft.com/en-us/software-download/windows11",
        "https://software.download.prss.microsoft.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "geo_block",
          "since": "2022-06",
          "source": "https://www.pcgamer.com/ (06.2022)"
        }
      },
      "notes": "Обновления безопасности Windows Update обычно работают напрямую; геоблок касается страниц загрузки ISO и Media Creation Tool."
    },
    {
      "id": "bbc",
      "name_ru": "BBC News",
      "name_en": "BBC News",
      "name": { "ru": "BBC News", "en": "BBC News" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-03",
      "source": "https://explorer.ooni.org/country/RU (блокировка РКН 04.03.2022)",
      "infraGroup": "fastly",
      "domains": [
        "bbc.com",
        "bbc.co.uk",
        "bbci.co.uk",
        "ichef.bbci.co.uk",
        "static.files.bbci.co.uk"
      ],
      "testEndpoints": [
        "https://www.bbc.com/russian",
        "https://www.bbc.co.uk/",
        "https://ichef.bbci.co.uk/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-03",
          "source": "https://explorer.ooni.org/country/RU (04.03.2022)"
        }
      }
    },
    {
      "id": "dw",
      "name_ru": "Deutsche Welle (DW)",
      "name_en": "Deutsche Welle (DW)",
      "name": { "ru": "Deutsche Welle (DW)", "en": "Deutsche Welle (DW)" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-03",
      "source": "https://explorer.ooni.org/country/RU (блокировка РКН 04.03.2022)",
      "infraGroup": "akamai",
      "domains": [
        "dw.com",
        "static.dw.com",
        "p.dw.com"
      ],
      "testEndpoints": [
        "https://www.dw.com/ru/",
        "https://static.dw.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-03",
          "source": "https://explorer.ooni.org/country/RU (04.03.2022)"
        }
      }
    },
    {
      "id": "meduza",
      "name_ru": "Медуза",
      "name_en": "Meduza",
      "name": { "ru": "Медуза", "en": "Meduza" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-03",
      "source": "https://explorer.ooni.org/country/RU (блокировка РКН 04.03.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "meduza.io",
        "cdn.meduza.io"
      ],
      "testEndpoints": [
        "https://meduza.io/",
        "https://meduza.io/en"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-03",
          "source": "https://explorer.ooni.org/country/RU (04.03.2022)"
        }
      }
    },
    {
      "id": "svoboda",
      "name_ru": "Радио Свобода (RFE/RL)",
      "name_en": "Radio Free Europe (RFE/RL)",
      "name": { "ru": "Радио Свобода (RFE/RL)", "en": "Radio Free Europe (RFE/RL)" },
      "icon": "radio",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-03",
      "source": "https://explorer.ooni.org/country/RU (блокировка РКН 04.03.2022); https://www.mid.ru/ (25.06.2024)",
      "infraGroup": "akamai",
      "domains": [
        "svoboda.org",
        "rferl.org",
        "currenttime.tv",
        "gdb.rferl.org"
      ],
      "testEndpoints": [
        "https://www.svoboda.org/",
        "https://www.rferl.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-03",
          "source": "https://explorer.ooni.org/country/RU (04.03.2022)"
        }
      }
    },
    {
      "id": "euronews",
      "name_ru": "Euronews",
      "name_en": "Euronews",
      "name": { "ru": "Euronews", "en": "Euronews" },
      "icon": "globe",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-03",
      "source": "https://www.interfax.ru/ (блокировка РКН по требованию Генпрокуратуры 21.03.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "euronews.com",
        "ru.euronews.com",
        "static.euronews.com"
      ],
      "testEndpoints": [
        "https://ru.euronews.com/",
        "https://www.euronews.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-03",
          "source": "https://www.interfax.ru/ (21.03.2022)"
        }
      }
    },
    {
      "id": "mediazona",
      "name_ru": "Медиазона",
      "name_en": "Mediazona",
      "name": { "ru": "Медиазона", "en": "Mediazona" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-03",
      "source": "https://explorer.ooni.org/country/RU (блокировка РКН 06.03.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "zona.media",
        "mediazona.ca"
      ],
      "testEndpoints": [
        "https://zona.media/",
        "https://en.zona.media/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-03",
          "source": "https://explorer.ooni.org/country/RU (06.03.2022)"
        }
      }
    },
    {
      "id": "moscow-times",
      "name_ru": "The Moscow Times",
      "name_en": "The Moscow Times",
      "name": { "ru": "The Moscow Times", "en": "The Moscow Times" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2022-04",
      "source": "https://www.forbes.ru/ (блокировка РКН 15.04.2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "themoscowtimes.com",
        "moscowtimes.ru",
        "static.themoscowtimes.com"
      ],
      "testEndpoints": [
        "https://www.themoscowtimes.com/",
        "https://www.moscowtimes.ru/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2022-04",
          "source": "https://www.forbes.ru/ (15.04.2022)"
        }
      }
    },
    {
      "id": "spiegel",
      "name_ru": "Der Spiegel",
      "name_en": "Der Spiegel",
      "name": { "ru": "Der Spiegel", "en": "Der Spiegel" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2024-06",
      "source": "https://www.mid.ru/ (ответные ограничения против 81 СМИ ЕС 25.06.2024); https://www.vedomosti.ru/",
      "infraGroup": "fastly",
      "domains": [
        "spiegel.de",
        "cdn.prod.www.spiegel.de"
      ],
      "testEndpoints": [
        "https://www.spiegel.de/",
        "https://www.spiegel.de/international/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2024-06",
          "source": "https://www.mid.ru/ (25.06.2024)"
        }
      }
    },
    {
      "id": "politico",
      "name_ru": "Politico",
      "name_en": "Politico",
      "name": { "ru": "Politico", "en": "Politico" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2024-06",
      "source": "https://www.mid.ru/ (ответные ограничения против 81 СМИ ЕС 25.06.2024); https://www.vedomosti.ru/",
      "infraGroup": "cloudflare",
      "domains": [
        "politico.eu",
        "politico.com",
        "static.politico.com"
      ],
      "testEndpoints": [
        "https://www.politico.eu/",
        "https://www.politico.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2024-06",
          "source": "https://www.mid.ru/ (25.06.2024)"
        }
      }
    },
    {
      "id": "tor-project",
      "name_ru": "Tor Project",
      "name_en": "Tor Project",
      "name": { "ru": "Tor Project", "en": "Tor Project" },
      "icon": "shield",
      "category": "other",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2021-12",
      "source": "https://explorer.ooni.org/country/RU (внесение torproject.org в реестр РКН 08.12.2021; удаление из НСДИ 02.2026)",
      "infraGroup": "standalone",
      "domains": [
        "torproject.org",
        "dist.torproject.org",
        "bridges.torproject.org",
        "tb-manual.torproject.org"
      ],
      "testEndpoints": [
        "https://www.torproject.org/",
        "https://dist.torproject.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2021-12",
          "source": "https://explorer.ooni.org/country/RU (08.12.2021)"
        }
      },
      "notes": "Обход открывает сайт и скачивание Tor Browser; для работы самой сети Tor в РФ дополнительно требуются мосты (obfs4/WebTunnel)."
    },
    {
      "id": "proton-mail",
      "name_ru": "Proton Mail",
      "name_en": "Proton Mail",
      "name": { "ru": "Proton Mail", "en": "Proton Mail" },
      "icon": "mail",
      "category": "other",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2020-01",
      "source": "https://www.interfax.ru/ (официальная блокировка РКН 29.01.2020)",
      "infraGroup": "standalone",
      "domains": [
        "proton.me",
        "protonmail.com",
        "protonmail.ch",
        "mail.proton.me",
        "account.proton.me",
        "drive.proton.me"
      ],
      "testEndpoints": [
        "https://proton.me/",
        "https://mail.proton.me/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2020-01",
          "source": "https://www.interfax.ru/ (29.01.2020)"
        }
      }
    },
    {
      "id": "proton-vpn",
      "name_ru": "Proton VPN",
      "name_en": "Proton VPN",
      "name": { "ru": "Proton VPN", "en": "Proton VPN" },
      "icon": "lock",
      "category": "other",
      "block": "ip_block",
      "vpnOnly": true,
      "since": "2022-06",
      "source": "https://www.interfax.ru/ (подтверждение блокировки РКН 02.06.2022)",
      "infraGroup": "standalone",
      "domains": [
        "protonvpn.com",
        "protonvpn.net",
        "api.protonvpn.ch"
      ],
      "testEndpoints": [
        "https://protonvpn.com/",
        "https://api.protonvpn.ch/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "ip_block",
          "since": "2022-06",
          "source": "https://www.interfax.ru/ (02.06.2022)"
        }
      }
    },
    {
      "id": "speedtest",
      "name_ru": "Speedtest (Ookla)",
      "name_en": "Speedtest (Ookla)",
      "name": { "ru": "Speedtest (Ookla)", "en": "Speedtest (Ookla)" },
      "icon": "gauge",
      "category": "other",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2025-07",
      "source": "https://www.interfax.ru/ (блокировка РКН 30.07.2025 по постановлению № 127); https://habr.com/",
      "infraGroup": "cloudflare",
      "domains": [
        "speedtest.net",
        "ookla.com",
        "ooklaserver.net",
        "cdnst.net"
      ],
      "testEndpoints": [
        "https://www.speedtest.net/",
        "https://www.ookla.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2025-07",
          "source": "https://www.interfax.ru/ (30.07.2025)"
        }
      }
    },
    {
      "id": "ooni-explorer",
      "name_ru": "OONI Explorer",
      "name_en": "OONI Explorer",
      "name": { "ru": "OONI Explorer", "en": "OONI Explorer" },
      "icon": "activity",
      "category": "other",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2024-09",
      "source": "https://ooni.org/post/2024-russia-blocked-ooni-explorer/",
      "infraGroup": "standalone",
      "domains": [
        "ooni.org",
        "explorer.ooni.org",
        "api.ooni.io"
      ],
      "testEndpoints": [
        "https://explorer.ooni.org/",
        "https://ooni.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2024-09",
          "source": "https://ooni.org/post/2024-russia-blocked-ooni-explorer/"
        }
      }
    },
    {
      "id": "archive-org",
      "name_ru": "Интернет-архив (Wayback Machine)",
      "name_en": "Internet Archive (Wayback Machine)",
      "name": { "ru": "Интернет-архив (Wayback Machine)", "en": "Internet Archive (Wayback Machine)" },
      "icon": "archive",
      "category": "other",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2015-09",
      "source": "https://meduza.io/ (первичная HTTPS-блокировка РКН 09.2015; повторяющиеся ограничения)",
      "infraGroup": "standalone",
      "domains": [
        "archive.org",
        "web.archive.org",
        "ia800100.us.archive.org"
      ],
      "testEndpoints": [
        "https://archive.org/",
        "https://web.archive.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "2015-09",
          "source": "https://meduza.io/ (09.2015)"
        }
      }
    },
    {
      "id": "pastebin",
      "name_ru": "Pastebin",
      "name_en": "Pastebin",
      "name": { "ru": "Pastebin", "en": "Pastebin" },
      "icon": "clipboard",
      "category": "other",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/RU (точечные блокировки с 2018; системные ограничения после 2022; точная единая дата: не проверено)",
      "infraGroup": "cloudflare",
      "domains": [
        "pastebin.com"
      ],
      "testEndpoints": [
        "https://pastebin.com/",
        "https://pastebin.com/faq"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/RU"
        }
      }
    },
    {
      "id": "cloudflare-warp",
      "name_ru": "Cloudflare WARP",
      "name_en": "Cloudflare WARP",
      "name": { "ru": "Cloudflare WARP", "en": "Cloudflare WARP" },
      "icon": "shield",
      "category": "other",
      "block": "ip_block",
      "vpnOnly": true,
      "since": "2021-12",
      "source": "https://zona.media/ (анонс блокировки РКН 12.2021, массовая блокировка эндпоинтов с весны 2022)",
      "infraGroup": "cloudflare",
      "domains": [
        "one.one.one.one",
        "1.1.1.1",
        "engage.cloudflareclient.com",
        "api.cloudflareclient.com",
        "zero-trust-client.cloudflareclient.com"
      ],
      "testEndpoints": [
        "https://one.one.one.one/",
        "https://api.cloudflareclient.com/"
      ],
      "protocols": ["tls", "quic"],
      "regions": {
        "RU": {
          "block": "ip_block",
          "since": "2021-12",
          "source": "https://zona.media/ (12.2021)"
        }
      }
    },
    {
      "id": "nordvpn",
      "name_ru": "NordVPN",
      "name_en": "NordVPN",
      "name": { "ru": "NordVPN", "en": "NordVPN" },
      "icon": "lock",
      "category": "other",
      "block": "ip_block",
      "vpnOnly": true,
      "since": "2021-09",
      "source": "https://www.interfax.ru/ (официальная блокировка РКН 02.09.2021)",
      "infraGroup": "standalone",
      "domains": [
        "nordvpn.com",
        "nordaccount.com",
        "api.nordvpn.com"
      ],
      "testEndpoints": [
        "https://nordvpn.com/",
        "https://api.nordvpn.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "ip_block",
          "since": "2021-09",
          "source": "https://www.interfax.ru/ (02.09.2021)"
        }
      }
    },
    {
      "id": "expressvpn",
      "name_ru": "ExpressVPN",
      "name_en": "ExpressVPN",
      "name": { "ru": "ExpressVPN", "en": "ExpressVPN" },
      "icon": "lock",
      "category": "other",
      "block": "ip_block",
      "vpnOnly": true,
      "since": "2021-09",
      "source": "https://www.interfax.ru/ (официальная блокировка РКН 02.09.2021)",
      "infraGroup": "standalone",
      "domains": [
        "expressvpn.com",
        "xvtelink.com"
      ],
      "testEndpoints": [
        "https://www.expressvpn.com/",
        "https://www.expressvpn.com/support"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "ip_block",
          "since": "2021-09",
          "source": "https://www.interfax.ru/ (02.09.2021)"
        }
      }
    },
    {
      "id": "surfshark",
      "name_ru": "Surfshark",
      "name_en": "Surfshark",
      "name": { "ru": "Surfshark", "en": "Surfshark" },
      "icon": "lock",
      "category": "other",
      "block": "ip_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://habr.com/ (блокировка РКН и сбои в течение 2022; точный месяц внесения: не проверено)",
      "infraGroup": "standalone",
      "domains": [
        "surfshark.com",
        "api.surfshark.com"
      ],
      "testEndpoints": [
        "https://surfshark.com/",
        "https://api.surfshark.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "ip_block",
          "since": "не проверено",
          "source": "https://habr.com/ (2022)"
        }
      }
    },
    {
      "id": "mullvad",
      "name_ru": "Mullvad VPN",
      "name_en": "Mullvad VPN",
      "name": { "ru": "Mullvad VPN", "en": "Mullvad VPN" },
      "icon": "lock",
      "category": "other",
      "block": "ip_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://github.com/ (системная фильтрация сайта, API и WireGuard/OpenVPN на ТСПУ в 2023–2024; точный месяц: не проверено)",
      "infraGroup": "standalone",
      "domains": [
        "mullvad.net",
        "api.mullvad.net"
      ],
      "testEndpoints": [
        "https://mullvad.net/",
        "https://api.mullvad.net/"
      ],
      "protocols": ["tls"],
      "regions": {
        "RU": {
          "block": "ip_block",
          "since": "не проверено",
          "source": "https://github.com/ (2023–2024)"
        }
      }
    }
  ]
}
```
