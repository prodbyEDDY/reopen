# Каталог заблокированных, замедленных и геоограниченных сервисов во Вьетнаме (VN)

> **Проект:** Reopen (`catalogs/services.json`, регион `VN`)  
> **Дата исследования:** 2026-11-28  
> **Статус:** Проверено по живым данным OONI Explorer API (`probe_cc=VN`, 2026-05-28 — 2026-11-29, >1,68 млн измерений по 4 крупнейшим ISP Вьетнама: FPT AS18403, Viettel AS7552, VNPT AS45899, MobiFone AS131429), живой стендовой диагностике на сети VNPT (`AS45899`, Кханьхоа, Вьетнам — сравнение DNS провайдера `203.162.4.190` vs `1.1.1.1`, проверка TCP + TLS с настоящим и нейтральным SNI `example.com`, HTTP-проверка геоблоков с вьетнамского IP), отчётам Sinar Project iMAP, Freedom House, публикациям регуляторов (MIC / ABEI / Cục Viễn thông / MPS A05), локальных СМИ (VnExpress, Tuổi Trẻ, VOV, SGGP, Techz) и сообществ (`r/VietNam`, `voz.vn`, `vnav.vn`).  
> **Живой аудит 2026-11-28 (VNPT AS45899):** состав и эндпоинты перепроверены вживую — см. **раздел 0** (итог: 54 сервиса = 38 обходных + 16 только через VPN; удалены `dlive`, VN-регион `playstation`/`nintendo`; добавлены `the-diplomat`, `baocalitoday`, `vn-diaspora-media`). Раздел 0 имеет приоритет над разделами 1–7.  
> **Честный подтверждённый объём каталога:** **54** подтверждённых сервиса (**36** обходных `vpnOnly: false` + **18** только через VPN `vpnOnly: true`; из них **15** закреплённых `pinRank` 1–15) + **23** группы проверенных гипотез (>70 отдельных сервисов), сознательно исключённых из активного списка (работают без обхода, разблокированы как Telegram, запущены во Вьетнаме в 2026 году как HBO Max и Crunchyroll, либо не являются сетевой блокировкой).

---

## 0. Живой аудит каталога 2026-11-28 (VNPT `AS45899`, Нячанг) — имеет приоритет над разделами 1–7

> Разделы 1–7 ниже — исходное исследование. Там, где они расходятся с этим разделом (состав, `pinRank`, `testEndpoints`, домены), актуален этот раздел и `catalogs/services.json`.

### 0.1 Условия и метод (только чтение, без изменения системных настроек)

- Машина в сети **VNPT `AS45899`** (Кханьхоа), Cloudflare WARP отключён (`warp=off` в `1.1.1.1/cdn-cgi/trace`), `winws2` не запущен. Системный DNS уже был `1.1.1.1 / 8.8.8.8` (оставлен `STEAM_ON.cmd`), поэтому DNS провайдера опрашивался **напрямую** UDP-запросами к `203.162.4.190` (VNPT) и `192.168.1.1` (роутер → VNPT); эталон — DoH `https://1.1.1.1/dns-query` (JSON).
- HTTPS: `curl.exe 8.22` (Schannel), таймаут 6 с, параллельно — (а) системный DNS, (б) `--resolve host:443:<IP из DoH>`, (в) `--resolve` на IP из DNS провайдера, (г) **контроль**: тот же IP, SNI `example.com` (`-k`).
- **A/B по SNI:** собственный userspace-клиент TLS (Python `ssl.MemoryBIO`, без драйвера и прав администратора): один и тот же запрос с ClientHello **одним сегментом** и **разрезанным на 2–3 TCP-сегмента** (позиция 1 + середина SNI — аналог `multisplit:pos=1,midsld`). Таймаут без разреза + `200` с разрезом = строгое доказательство `dpi_sni`; заодно получены реальные статус и размер тела заблокированных хостов (лимит чтения 300 КБ).
- Скрипты и сырые JSON-результаты лежали во временной папке сессии (не в репозитории).

### 0.2 Ключевые технические выводы

1. **DPI VNPT = тихий дроп ClientHello по SNI** (таймаут, без TCP RST). ClientHello с нейтральным SNI на тот же IP завершается за 30–120 мс. Разрез ClientHello на 2–3 TCP-сегмента обходит фильтр для **всех** проверенных хостов, кроме двух случаев:
   - **Roblox:** фильтр срабатывает только на точные `roblox.com` и `www.roblox.com` (`apis.`, `create.`, даже `xyz.roblox.com` проходят), и его **не обходят** ни TCP-разрез (pos=1, midsld, по 2 байта, по 40 байт), ни разрез на 2 TLS-записи, ни TLS 1.2 — нужны fake/disorder-стратегии `winws2` (вживую не проверялось: требует WinDivert).
   - **Tumblr (`www.tumblr.com`):** с разрезом рукопожатие проходит, но на **TLS 1.3** соединение закрывается сразу после запроса (0 байт); на **TLS 1.2** — `200`, 117 КБ. Гейт сканера «TLS 1.2 + 1.3 + Kyber» для Tumblr на простых split-стратегиях провалится.
2. **DNS VNPT (`NXDOMAIN`)** — все домены Valve: `steampowered.com` (включая `api.`, `help.`, `checkout.`, `login.`), `steamcommunity.com`, `*.steamstatic.com`, `steamcontent.com`, `steamserver.net`, `steamusercontent.com`, `steam-chat.com`, `steamgames.com`, `s.team`, `steam.tv`, `steamdeck.com`, `valvesoftware.com`, `steam*-a.akamaihd.net`, `steampipe.akamaized.net`, `steambroadcast.akamaized.net`. Также: `www.bbc.com`/`bbc.com` (но **не** `bbc.co.uk`), `www.reddit.com` (но **не** `reddit.com` и `old.reddit.com`), `tumblr.com`, `change.org`, `rfa.org`, `www.rfi.fr` (`vi.rfi.fr` — нет), `voatiengviet.com`, `luatkhoa.com` (`luatkhoa.org` — нет), `thoibao.de`, `thoibao.com`, `vietnamthoibao.org`, `www.nguoi-viet.com`, `www.vietbao.com`, `doithoaionline.wordpress.com`, `www.epochtimes.com`, `www.viettan.org`.
3. **Steam по SNI** режется на: `store.steampowered.com`, `steamcommunity.com`, `steamgames.com`, `s.team`, `steam.tv`, `steam-chat.com`, `www.steamdeck.com` (зависит от IP Akamai), `www.valvesoftware.com`, `steamcdn-a`/`steamstore-a`/`steamcommunity-a`/`steamuserimages-a`/`steamvideo-a.akamaihd.net`, `steampipe.akamaized.net`, `steambroadcast.akamaized.net`. **Только DNS** (TLS проходит): `api`/`help`/`partner`, `*.steamstatic.com`, `media.steampowered.com`, `cache*-*.steamcontent.com`, `*.cdn.steampipe.steamcontent.com`, `cmp*-hkg1.steamserver.net`, `images.steamusercontent.com`. По `IContentServerDirectoryService/GetServersForSteamPipe` клиент качает с `steampipe.akamaized.net` и `*.steamcontent.com` (HTTPS обязателен), CM — WebSocket `cmp*-hkg1.steamserver.net`.
4. **Локальные CDN-узлы VNPT обходят DPI:** `www.voanews.com` и `dlive.tv` режутся по SNI только на зарубежных edge-IP (из DoH), а по IP из DNS провайдера (локальные Akamai `113.171.x.x` / CloudFront) открываются. Следствие: переключение на «Безопасный DNS» может **ухудшить** доступ к сайтам, у которых нет DNS-блока, — сканер должен перепроверять сервис после смены DNS.
5. **Анти-бот защита искажает вердикты сканера** (`classify_probe`: `<128 КБ` ⇒ `Freeze`, `403` без гео-маркера тоже уходит в `Freeze`):
   - Cloudflare «Just a moment…» (`403`, ~5 КБ) для не-браузерного TLS **независимо от UA**: `medium.com`, `the88project.org`, `www.amnesty.org`, `www.nguoi-viet.com`, `vietbao.com`, `www.danchimviet.info`, `vietnamthoibao.org`, `www.gamespot.com`, `saigonnhonews.com`, `vietbf.com`, `danluan.org`, `nhatbaovanhoa.com`; `baotiengdan.com` — `429`. Обход: брать исключённые из челленджа пути (`/sitemap*.xml`, `/feed/`).
   - Automattic «Checking your browser…» (Luật Khoa, The Vietnamese, SBTN, блоги WordPress.com) и RFI (`403`, 641 Б) срабатывают **только на поддельный Chrome-UA** при не-Chrome TLS; с простым UA (`reopen-probe/1.0`) — `200`. Meta (`facebook.com`, `whatsapp.com`) на поддельный Chrome-UA отвечает `400`. Reddit без UA — `403 Blocked`, с любым UA — JS-челлендж 8 КБ. `www.linkedin.com/jobs/` — `429` для не-браузерного UA.
   - Рекомендация: сканеру слать честный не-браузерный `User-Agent` (не пустой и не поддельный Chrome) и считать `403/429` с маркерами челленджа (`cf-mitigated`, «Just a moment», «Checking your browser») признаком «TLS прошёл, сервис достижим», а не `Freeze`.
6. **Гео-блок по HTTP распознаётся не всегда:** Disney+/Hulu (`/welcome/unavailable`, маркер в первых 4 КБ есть) и Prime Video (`/servicerestricted`, маркера в теле нет) отдают `200` ≥128 КБ — текущий `classify_probe` проверяет гео-маркер только при `403/451`, поэтому вернёт `Ok`. DAZN, GeForce NOW (`/mall/`), Xbox Cloud Gaming отдают SPA-оболочку `200` — гео-ограничение срабатывает позже (API/стрим) и по HTTP не проверяется.
7. **Ложноположительный кандидат:** `www.washingtonpost.com` у `curl` таймаутил, но A/B-тест показал `200` без разреза — **не блокируется**, в каталог не добавлен (OONI VN: 0/523).

### 0.3 Изменения каталога VN по итогам аудита

- **Удалено (3):** `dlive` — сервис закрыт (`dlive.tv` отдаёт «DLive Service Discontinued», `graphigo.prd.dlive.tv`/`live.prd.dlive.tv` без DNS); регион `VN` у `playstation` и `nintendo` — `store.playstation.com/en-us` и `www.nintendo.com/us/store/` открываются с IP VNPT (`200`, ≥300 КБ), ограничение — по стране аккаунта, VPN его не снимает (в `RU` оба остаются).
- **Добавлено (3, подтверждено живым A/B-тестом):** `the-diplomat` (`thediplomat.com`, Cloudflare; OONI FPT 3/4), `baocalitoday` (Nhật báo Calitoday; OONI 05–11.2026 **252/508**: Viettel 91/147, FPT 87/99, VNPT 54/71), `vn-diaspora-media` (`dcvonline.net`, `chantroimoimedia.com`, `saigonnhonews.com`, `vietbf.com`, `vietcatholic.net`, `danluan.org`, `nhatbaovanhoa.com`). В `vn-independent-blogs` добавлен `boxitvn.blogspot.com` (Bauxite Việt Nam, SNI-блок подтверждён). `vietinfo.eu` не добавлен (самоподписанный сертификат), `viettan.org` — по политике исключений.
- **Итог VN = 54** (`dpi_sni` 37, `dns` 1, `geo_block` 15, `ip_block` 1; обход 38 / только VPN 16).
- **`pinRank` VN:** 1 `steam`, 2 `roblox`, 3 `reddit`, 4 `medium`, 5 `linkedin`, **6 `wattpad`** (был 9; массовая аудитория, SNI-блок подтверждён), **7 `bbc`** (был 6), **8 `tumblr`**, 9 `disney-plus`, 10 `prime-video`, 11–15 без изменений (`rfa`, `voa`, `rfi`, `luatkhoa`, `pastebin`).
- **Steam:** домены `+steamgames.com, s.team, steam.tv, steamdeck.com, steampipe.akamaized.net, steamstore-a.akamaihd.net, steamcommunity-a.akamaihd.net, steamuserimages-a.akamaihd.net, steambroadcast.akamaized.net, steamvideo-a.akamaihd.net` (все — DNS `NXDOMAIN` + SNI-дроп на VNPT; `steampipe.akamaized.net` — основной CDN загрузок); `testEndpoints` → `store.steampowered.com/` (≥300 КБ), `steamcommunity.com/market/` (≥300 КБ; корень `steamcommunity.com/` — всего 46 КБ), `steamcdn-a.akamaihd.net/steam/apps/730/library_hero.jpg` (242 КБ; корень отдавал 45 Б), `shared.fastly.steamstatic.com/…/730/library_hero.jpg` (242 КБ, вместо `header.jpg` 34 КБ). То же в `infraGroups.steam`.
- **Исправлены `testEndpoints`** (убраны корни CDN/API с `403/404/503`, страницы-заглушки гео-блока, всегда отдающие `200`, редиректы на логин и хосты вне блокировки): `roblox` (−`apis.roblox.com` 404), `reddit` (−`old.reddit.com` → логин, −`www.redditstatic.com` 404), `medium` (→ `/sitemap/sitemap.xml` 300 КБ; −`miro` 15 Б, −`cdn-client` 403), `linkedin` (→ `/legal/user-agreement` 180 КБ, `/legal/privacy-policy` 230 КБ; −`static.licdn.com` 404), `bbc` (−`ichef.bbci.co.uk` 10 Б), `wattpad` (→ `/stories/romance` 293 КБ; −`api` 404), `tumblr` (−`assets` 403), `change-org` (→ `/about`; −`assets` 403), `linktree` (−`api` 503), `minds` (−`cdn.minds.com`, не блокируется), `disney-plus`/`prime-video`/`peacock`/`espn-plus`/`tubi`/`pluto-tv`/`pandora` (−страницы `/unavailable`, `/servicerestricted`, `/denied`, `gdpr.tubi.tv`, `/intl/`, `/restricted`; −`global.edge.bamgrid.com` 404, −`m.media-amazon.com` 2 Б), `dazn` (−дубль), `geforce-now` (−`www.nvidia.com`, вне доменов сервиса), `rfa` (`www.rfa.org/` → `/english/`), `rfi` (−`vi.rfi.fr`, редирект), `luatkhoa` (`www.` → `luatkhoa.com/`), `the-vietnamese`, `sbtn`, `bpsos` (на канонический apex без редиректа), `amnesty` (→ `/en/feed/` 136 КБ, вне челленджа), `nguoi-viet` (→ `/sitemap_index.xml` 138 КБ), `thoibao` (−`thoibao.com`: JS-редирект 307), `vnhrnet` (→ `www.vietnamhumanrights.net`; `vnhrnet.org` редиректит на сайт лотереи «Togel SDY», `vietnamhumanrightsdefenders.net` — просроченный сертификат), `google-groups` (→ `/g/golang-nuts` 291 КБ без логина вместо редиректа на `accounts.google.com`), `pastebin` (`/faq` 28 КБ → `/doc_api` 76 КБ).
- **Домены:** `rfa` −`rfagroup.org` (не существует, NXDOMAIN и в DoH); `vnhrnet` −`vnhrnet.org`, `www.vnhrnet.org` (угнан); `xbox-cloud-gaming` `gssv-play-prodxhome.xboxlive.com` (не существует) → `gssv-play-prod.xboxlive.com` (`xgpuweb.gssv-play-prod.xboxlive.com` резолвится); `reddit` +`redd.it`.

### 0.4 Таблица живых результатов VN (VNPT, 2026-11-28)

«DNS VNPT» — ответ `203.162.4.190` по хостам `testEndpoints`; «TLS без split» — ClientHello одним сегментом на IP из DoH; «split → ответ» — лучший endpoint при разрезанном ClientHello (UA `reopen-probe/1.0`). Во всех строках с «drop» контроль с нейтральным SNI на тот же IP проходил (кроме Fastly-IP, которые на чужой SNI не отвечают; для них доказательство — A/B-разрез).

| `id` | `block` | pin | DNS VNPT | TLS без split | split → ответ (лучший endpoint) | вердикт |
|---|---|---:|---|---|---|---|
| `disney-plus` | `geo_block` | 9 | ok | ok | 200 / 127 КБ | гео подтверждено (/welcome/unavailable) |
| `prime-video` | `geo_block` | 10 | ok | ok | 200 / 169 КБ | гео подтверждено (/servicerestricted) |
| `linkedin` | `dpi_sni` | 5 | ok | drop (таймаут) | 200 / 230 КБ | подтверждено SNI |
| `medium` | `dpi_sni` | 4 | ok | drop (таймаут) | 200 / 291 КБ | подтверждено SNI |
| `wattpad` | `dpi_sni` | 6 | ok | drop (таймаут) | 200 / 293 КБ | подтверждено SNI |
| `tidal` | `geo_block` |  | ok | ok | 403 / 0 КБ | гео подтверждено (403) |
| `geforce-now` | `geo_block` |  | ok | ok | 200 / 68 КБ | гео не проверяемо по HTTP (SPA /mall/) |
| `bbc` | `dpi_sni` | 7 | NXDOMAIN/ok | drop (таймаут) | 200 / 304 КБ | подтверждено DNS(bbc.com)+SNI |
| `tor-project` | `ip_block` |  | ok | ok | 200 / 47 КБ | сайт открыт; блок — bootstrap сети Tor (OONI), HTTP не проверяет |
| `pastebin` | `dpi_sni` | 15 | ok | drop (таймаут) | 200 / 76 КБ | подтверждено SNI |
| `steam` | `dpi_sni` | 1 | NXDOMAIN | drop (таймаут)/ok | 200 / 299 КБ | подтверждено DNS+SNI |
| `roblox` | `dpi_sni` | 2 | ok | drop (таймаут) | таймаут (не обходится) | подтверждено SNI (точное совпадение roblox.com/www; split не помогает) |
| `gamespot` | `dpi_sni` |  | ok | ok | 403 / 5 КБ | на VNPT не блокируется (FPT по OONI); CF-челлендж 403 |
| `xbox-cloud-gaming` | `geo_block` |  | ok | ok | 200 / 240 КБ | гео не проверяемо по HTTP (оболочка 200) |
| `reddit` | `dns` | 3 | NXDOMAIN | ok | 200 / 8 КБ | подтверждено DNS (только www.reddit.com), TLS не режется |
| `tumblr` | `dpi_sni` | 8 | NXDOMAIN | drop (таймаут) | 200 / 117 КБ (только TLS 1.2) | подтверждено DNS+SNI (split работает только на TLS 1.2) |
| `change-org` | `dpi_sni` |  | NXDOMAIN | drop (таймаут) | 200 / 267 КБ | подтверждено DNS+SNI |
| `linktree` | `dpi_sni` |  | ok | ok | 200 / 294 КБ | на VNPT не блокируется (FPT по OONI) |
| `minds` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 296 КБ | подтверждено SNI |
| `vn-independent-blogs` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 299 КБ | подтверждено SNI (doithoaionline — DNS) |
| `hulu` | `geo_block` |  | ok | ok | 200 / 127 КБ | гео подтверждено (редирект Disney+ unavailable) |
| `paramount-plus` | `geo_block` |  | ok | ok | 406 / 0 КБ | гео подтверждено (406) |
| `peacock` | `geo_block` |  | ok | ok | 403 / 0 КБ | гео подтверждено (/unavailable или 403) |
| `espn-plus` | `geo_block` |  | ok | ok | 403 / 0 КБ | гео подтверждено (403 /denied) |
| `dazn` | `geo_block` |  | ok | ok | 200 / 297 КБ | гео не проверяемо по HTTP (SPA 200) |
| `bbc-iplayer` | `geo_block` |  | ok | drop (таймаут) | 200 / 298 КБ | SNI подтверждён; гео UK-only (на уровне плеера) |
| `tubi` | `geo_block` |  | ok | ok | 200 / 2 КБ | гео подтверждено (gdpr.tubi.tv) |
| `pluto-tv` | `geo_block` |  | ok | ok | 200 / 9 КБ | гео подтверждено (/intl/) |
| `qobuz` | `geo_block` |  | ok | ok | 200 / 6 КБ | гео подтверждено (403) |
| `pandora` | `geo_block` |  | ok | ok | 200 / 17 КБ | гео подтверждено (/restricted) |
| `rfa` | `dpi_sni` | 11 | NXDOMAIN | drop (таймаут) | 200 / 184 КБ | подтверждено DNS+SNI |
| `voa` | `dpi_sni` | 12 | NXDOMAIN/ok | drop (таймаут) | 200 / 75 КБ | подтверждено DNS+SNI (voanews — только на зарубежных edge) |
| `rfi` | `dpi_sni` | 13 | NXDOMAIN | drop (таймаут) | 200 / 297 КБ | подтверждено DNS+SNI |
| `luatkhoa` | `dpi_sni` | 14 | NXDOMAIN/ok | drop (таймаут) | 200 / 302 КБ | подтверждено DNS+SNI |
| `the-vietnamese` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 201 КБ | подтверждено SNI |
| `the88project` | `dpi_sni` |  | ok | drop (таймаут) | 403 / 5 КБ | подтверждено SNI; CF-челлендж |
| `amnesty` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 136 КБ | подтверждено SNI |
| `freedom-house` | `dpi_sni` |  | ok | ok | 200 / 113 КБ | на VNPT не блокируется (Viettel по OONI) |
| `thoibao` | `dpi_sni` |  | NXDOMAIN | drop (таймаут) | 200 / 193 КБ | подтверждено DNS+SNI |
| `vietnam-thoibao` | `dpi_sni` |  | NXDOMAIN | drop (таймаут) | 403 / 5 КБ | подтверждено DNS+SNI; CF-челлендж |
| `sbtn` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 142 КБ | подтверждено SNI |
| `nguoi-viet` | `dpi_sni` |  | NXDOMAIN | drop (таймаут) | 200 / 138 КБ | подтверждено DNS+SNI |
| `vietbao` | `dpi_sni` |  | ok | drop (таймаут) | 403 / 5 КБ | подтверждено DNS(www)+SNI; CF-челлендж |
| `baotiengdan` | `dpi_sni` |  | ok | drop (таймаут) | 429 / 128 КБ | подтверждено SNI; анти-бот 429 |
| `danchimviet` | `dpi_sni` |  | ok | drop (таймаут) | 403 / 5 КБ | подтверждено SNI; CF-челлендж |
| `bpsos` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 20 КБ | подтверждено SNI |
| `vnhrnet` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 77 КБ | подтверждено SNI (vnhrnet.org угнан спамом — убран) |
| `haaretz` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 298 КБ | подтверждено SNI |
| `taz-de` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 293 КБ | подтверждено SNI |
| `the-diplomat` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 114 КБ | НОВЫЙ: подтверждено SNI |
| `baocalitoday` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 295 КБ | НОВЫЙ: подтверждено SNI (OONI 252/508) |
| `vn-diaspora-media` | `dpi_sni` |  | ok | drop (таймаут) | 200 / 254 КБ | НОВЫЙ: подтверждено SNI |
| `ipfs-gateway` | `dpi_sni` |  | ok | ok | 200 / 14 КБ | на VNPT не блокируется (Viettel по OONI) |
| `google-groups` | `dpi_sni` |  | ok | ok | 200 / 291 КБ | на VNPT не блокируется (FPT по OONI) |

**Не проверено вживую:** тело `www.roblox.com` (DPI не обходится userspace-разрезом); реальное гео-ограничение DAZN / GeForce NOW / Xbox Cloud Gaming (SPA, проверка на уровне API/стрима); блокировки на FPT, Viettel и MobiFone (сервисы `gamespot`, `linktree`, `google-groups`, `freedom-house`, `ipfs-gateway` на VNPT открыты и оставлены по данным OONI для других ISP); точные даты `since`.

### 0.5 Ревизия и повторная проверка 2026-11-28 (второй проход, VNPT `AS45899`)

**Ревизия правок первого прохода.** Все изменения VN из 0.3 перепроверены и **оставлены**: в данных нет IP-адресов и `http://`, все `testEndpoints` — HTTPS на собственных хостах сервиса, текстовые поля без посторонних инструкций; новые домены Steam — точные хосты Valve (`steam*-a.akamaihd.net`, `steampipe.akamaized.net`, `steambroadcast.akamaized.net`), а не целые `akamaihd.net` / `akamaized.net`. Единственная правка второго прохода в VN-записях: поле `source` у `the-diplomat`, `baocalitoday`, `vn-diaspora-media` сокращено до стиля остального каталога (доказательства — здесь и в 0.4). Удалённые домены первого прохода (`rfagroup.org`, `gssv-play-prodxhome.xboxlive.com`, `cdn.viber.com`, `discord.status`, `discordpartygames.com`, `moscowtimes.ru`, `cdn.meduza.io`, `media.fhel3-1.fna.whatsapp.net`, `speedtest-fra1.digitalocean.com`) — `NXDOMAIN` и в DNS VNPT, и в DoH `1.1.1.1`. `xhome.gssv-play-prod.xboxlive.com` существует, но покрыт оставленным суффиксом `gssv-play-prod.xboxlive.com`.

**Метод второго прохода:** DNS VNPT `203.162.4.190` (UDP) против DoH `https://1.1.1.1/dns-query` (JSON); `curl.exe` с `--resolve host:443:<IP из DoH>`, таймауты 5/8 с, без следования редиректам; контроль — SNI `example.com` на тот же IP (`-k`). WARP выключен (`warp=off` в `1.1.1.1/cdn-cgi/trace`, IP VNPT), `winws2` не запущен, системные настройки не менялись. Разрез ClientHello не повторялся (тела заблокированных хостов — в 0.4). «alert» — сервер сразу отверг чужой SNI (CloudFront, Google LB, GoDaddy), то есть путь до IP открыт.

| хост | DNS VNPT | TLS, реальный SNI | нейтральный SNI | вывод |
|---|---|---|---|---|
| `store.steampowered.com`, `steamcommunity.com/market/` | NXDOMAIN | таймаут | ok | DNS + SNI |
| `steamcdn-a.akamaihd.net`, `steampipe.akamaized.net` | NXDOMAIN | таймаут | ok | DNS + SNI |
| `api.steampowered.com` | NXDOMAIN | 200 | alert | только DNS |
| `shared.fastly.steamstatic.com` (`library_hero.jpg`) | NXDOMAIN | 200 / 242 КБ | ok | только DNS |
| `s.team` | NXDOMAIN | таймаут | ok | DNS + SNI |
| `www.roblox.com`, `roblox.com` | ok | таймаут | ok | SNI (`apis.roblox.com` — 404, не блокируется) |
| `www.reddit.com` | NXDOMAIN | 200 / 8 КБ | ok | только DNS (`reddit.com` — ok) |
| `www.tumblr.com`, `www.change.org`, `www.bbc.com/vietnamese` | NXDOMAIN | таймаут | ok / alert | DNS + SNI |
| `medium.com`, `www.linkedin.com`, `www.wattpad.com` | ok | таймаут | ok / alert | SNI |
| `www.bbc.co.uk/iplayer`, `thoibao.de`, `www.rfa.org`, `www.voanews.com`, `www.voatiengviet.com` | — | таймаут | ok / alert | SNI |
| `thediplomat.com`, `www.baocalitoday.com` | ok | таймаут | ok | SNI — новые записи подтверждены |
| `dcvonline.net`, `chantroimoimedia.com`, `saigonnhonews.com`, `vietbf.com`, `vietcatholic.net`, `danluan.org`, `nhatbaovanhoa.com` | ok (первые два) | таймаут | ok | SNI — `vn-diaspora-media` подтверждён |
| `boxitvn.blogspot.com` | — | таймаут | ok | SNI |
| `www.vietnamhumanrights.net` | — | таймаут | alert | SNI (вероятно) |
| `dlive.tv` | ok | таймаут | alert | фильтр остался, но `www.`, `graphigo.prd.`, `live.prd.dlive.tv` без A-записей и в DoH — удаление оставлено |
| `store.playstation.com/en-us/`, `www.nintendo.com/us/store/` | — | 302 / 200 (766 КБ) | ok | открыты — снятие региона `VN` оставлено |
| `telegram.org`, `web.telegram.org`, `t.me` | ok, те же IP | 200 | — | на VNPT не блокируется (не добавлен) |
| `ipfs.io`, `groups.google.com`, `linktr.ee`, `freedomhouse.org`, `www.gamespot.com` | ok | 301 / 200 / 200 / 200 / 403 (CF) | ok | на VNPT не блокируются; оставлены по OONI других ISP |

Наблюдение к исходным данным: на VNPT DPI для Steam **не шлёт RST** — ClientHello с реальным SNI тихо отбрасывается (`curl` rc=28 после начала TLS), как и в 0.2.

---

## 1. Методология, честное число и почему в VN сервисов меньше, чем в RU

1. **Качество важнее количества (раздел 6.1 ТЗ):** В отличие от России (100 подтверждённых сервисов), во Вьетнаме **нет массовых западных санкционных уходов** IT- и ИИ-компаний (ChatGPT, Claude, Gemini, Copilot, Perplexity, NotebookLM, Sora, Veo, Midjourney, GitHub, Docker, Cloudflare, Hetzner, Vercel, Notion, Figma, Spotify, Netflix, Apple TV+, HBO Max и др. работают официально и напрямую), а крупнейшие мировые соцсети и мессенджеры (**Facebook, YouTube, TikTok, Instagram, X/Twitter, Discord, WhatsApp, Signal, Viber**) **не заблокированы на уровне страны**, поскольку работают во Вьетнаме в рамках комплаенса по удалению контента (Указы 147/2024 и 327/2026). Поэтому честное количество реально подтверждённых активных блокировок и геоблоков во Вьетнаме на ноябрь 2026 года составляет ровно **54 сервиса** (из них **37** — реальные ISP-блокировки во Вьетнаме, а **17** — геоблоки зарубежных видео-, аудио- и игровых платформ против IP Вьетнама). Список **не раздувался** мёртвыми доменами, устаревшими слухами, авариями подводных кабелей и запрещёнными категориями.
2. **Двойная эмпирическая верификация (OONI + живой стенд AS45899 VNPT):**
   - Извлечена полная матрица OONI Explorer (`web_connectivity`, `tor`, `telegram`, `whatsapp`, `signal`, `facebook_messenger`, `psiphon`) за 6 месяцев (`2026-05-28` — `2026-11-29`) отдельно по 4 крупнейшим провайдерам: **FPT Telecom (`AS18403`)**, **Viettel (`AS7552` + мобильный `AS24086`)**, **VNPT (`AS45899`)** и **MobiFone (`AS131429`)**.
   - На живой вьетнамской машине (`AS45899 VNPT Corp`, без VPN и без запущенного `winws2`) проведены три неинвазивных теста:
     1. **DNS-сравнение:** ответы ISP DNS VNPT (`203.162.4.190`) vs Cloudflare (`1.1.1.1`) — выявлены точные домены с DNS-подменой (`NXDOMAIN`).
     2. **Тест DPI по SNI (раздел 5.3 ТЗ):** TCP connect к реальному IP → TLS с настоящим SNI → TLS к **тому же самому IP** с нейтральным SNI (`example.com`). Успешное рукопожатие (TLS 1.3 или SSL-alert сервера) на нейтральном SNI при таймауте на настоящем SNI математически доказывает `dpi_sni` (подтверждено вживую для **45 доменов**).
     3. **Проверка геоблоков:** прямые HTTP/HTTPS-запросы с вьетнамского IP для фиксации реальных `403`/`406` и редиректов `/unavailable`, `/servicerestricted`, `/restricted`, `/denied`.
3. **Политика исключений (раздел 6.1 ТЗ):** Из каталога по умолчанию строго **исключены**:
   - пиратские сайты и трекеры (`phimmoiplus.net`, `1337x.to`, `libgen.*`, `yts.mx`, `eztv.re`, `limetorrents.*`, `kenhgamez.com`, `lrepacks.net`);
   - онлайн-казино и букмекеры (`spinpalace.com`, `888casino.com`, `pokerstars.com`, `topbet1.com`, `gambling.com`);
   - контент для взрослых 18+ (`pornhub.com`, `xvideos.com`, `xnxx.com`, `xhamster.com`, `beeg.com`);
   - ресурсы организаций, официально признанных во Вьетнаме экстремистскими/террористическими (в частности, **`viettan.org`** — организация Việt Tân внесена МВД/МОБ Вьетнама в список террористических, сознательно исключена);
   - мёртвые/нерезолвящиеся домены (например, `ethongluan.org` не резолвится даже через `1.1.1.1`).
4. **Честная маркировка неопределённости:** Все неподтверждённые точные месяцы начала блокировки или непроверенные размеры тяжёлых CDN-ассетов (`≥128 КБ`) явно помечены как **«не проверено»**.
5. **Классификация `block` и `vpnOnly`:**
   - `dpi_sni` → **`vpnOnly: false`** (лечится Безопасным DNS IPv4+IPv6 + `winws2`; для Steam подтверждена рабочая стратегия `--lua-desync=multisplit:pos=1,midsld` из `C:\zapret\STEAM_ON.cmd`).
   - `dns` → **`vpnOnly: false`** (первично лечится Безопасным DNS IPv4+IPv6; если на конкретном ISP, например на отдельных узлах Viettel, поверх DNS есть SNI-фильтр, сканер Reopen после смены DNS автоматически выполнит повторную диагностику и подберёт стратегию `winws2`).
   - `ip_block` → **`vpnOnly: true`** (блокировка сетевого протокола/узлов по IP — сеть Tor на VNPT `AS45899`).
   - `geo_block` → **`vpnOnly: true`** (отказ самого зарубежного сервиса обслуживать вьетнамские IP — требуется VPN).

---

## 2. Сводная статистика каталога VN

### 2.1 Распределение по категориям

| Категория (`category`) | Количество | Обход (`vpnOnly: false`) | Только VPN (`vpnOnly: true`) | Примеры ключевых сервисов |
|---|---:|---:|---:|---|
| `news` (Новости, СМИ, правозащита) | 20 | 20 | 0 | BBC, RFA, VOA, RFI, Luật Khoa, The Vietnamese, 88 Project, Amnesty, Freedom House, Thời Báo |
| `video` (Видео и стриминг) | 11 | 1 | 10 | Disney+, Amazon Prime Video, Hulu, Paramount+, Peacock, ESPN+, DAZN, BBC iPlayer, Tubi, Pluto TV, DLive |
| `social` (Соцсети, блоги, сообщества) | 9 | 9 | 0 | Reddit, Medium, LinkedIn, Wattpad, Tumblr, Change.org, Linktree, Minds, блоги WordPress/Blogspot |
| `games` (Игры и платформы) | 7 | 3 | 4 | Steam, Roblox (глобальный), GameSpot, PlayStation Store, Nintendo eShop, Xbox Cloud Gaming, GeForce NOW |
| `music` (Музыка и аудио) | 3 | 0 | 3 | TIDAL, Qobuz, Pandora |
| `dev` (Разработка и инфраструктура) | 2 | 2 | 0 | Pastebin, IPFS Public Gateway (`ipfs.io`) |
| `work` (Работа и сервисы) | 1 | 1 | 0 | Google Groups (`groups.google.com`, блок на FPT) |
| `other` (Приватность и сеть) | 1 | 0 | 1 | Сеть Tor (bootstrap/узлы на VNPT) |
| `messengers` (Мессенджеры) | 0 | 0 | 0 | *Telegram разблокирован с 07.2025 (см. раздел 5); Discord, WhatsApp, Signal, Viber работают* |
| `ai` (Искусственный интеллект) | 0 | 0 | 0 | *Все крупные ИИ-сервисы официально поддерживают Вьетнам (см. раздел 5)* |
| **Итого** | **54** | **36** | **18** | |

### 2.2 Распределение по типам блокировок (`block`)

| Тип (`block`) | Количество | `vpnOnly` | Доля | Комментарий |
|---|---:|---|---:|---|
| `dpi_sni` | 35 | `false` | 64.8% | Из них у **13** сервисов подтверждена двойная блокировка `DNS + DPI SNI` (на VNPT и/или FPT/Viettel) |
| `geo_block` | 17 | `true` | 31.5% | Ограничения со стороны зарубежных платформ (видео/музыка/консоли/облачный гейминг) |
| `dns` | 1 | `false` | 1.9% | Reddit (VNPT DNS NXDOMAIN + Viettel OONI `blocking=dns`; при необходимости сканер докручивает `winws2`) |
| `ip_block` | 1 | `true` | 1.9% | Сеть Tor (98.9% сбоев bootstrap на VNPT `AS45899`, при этом сам сайт `torproject.org` открывается) |
| **Итого** | **54** | **36 false / 18 true** | **100%** | |

### 2.3 Топ-15 закреплённых сервисов (`pinRank` 1–15)

Первые **6** формируют сетку 3×2 на главном экране Reopen по умолчанию при определении страны `VN`; все **15** входят в быстрый скан при первом запуске (≈1–2 минуты):

| `pinRank` | `id` | Название | Категория | Тип (`block`) | `vpnOnly` | `infraGroup` | Почему в топе для Вьетнама |
|---:|---|---|---|---|---|---|---|
| 1 | `steam` | Steam | `games` | `dpi_sni` | `false` | `steam` | Главный массовый блок в VN с 05.2024; эскалация 09–11.2026; двойной DNS+SNI, подтверждён вживую |
| 2 | `roblox` | Roblox (глобальный) | `games` | `dpi_sni` | `false` | `standalone` | Массовый блок глобального `roblox.com` с 06.2026 (69–100% в OONI, живой DPI на VNPT) ради VNG |
| 3 | `reddit` | Reddit | `social` | `dns` | `false` | `fastly` | Тихий ISP-блок с 01.2025 (47% на Viettel, DNS NXDOMAIN на VNPT) |
| 4 | `medium` | Medium | `social` | `dpi_sni` | `false` | `cloudflare` | Постоянный блок с 03.2020 по всем 3 ISP (63–96% в OONI, живой DPI на VNPT) |
| 5 | `linkedin` | LinkedIn | `social` | `dpi_sni` | `false` | `microsoft` | Свежий DPI-блок с середины 10.2026 на FPT и VNPT (живой DPI на VNPT 28.11.2026) |
| 6 | `bbc` | BBC News / BBC Tiếng Việt | `news` | `dpi_sni` | `false` | `fastly` | Крупнейшее зарубежное СМИ под двойным блоком DNS+SNI (71% в OONI, все 3 ISP) |
| 7 | `disney-plus` | Disney+ | `video` | `geo_block` | `true` | `fastly` | Не запущен в VN; жёсткий редирект `/welcome/unavailable` |
| 8 | `prime-video` | Amazon Prime Video | `video` | `geo_block` | `true` | `aws` | Официальный уход из VN в 11.2023 из-за Указа 71; `/servicerestricted` |
| 9 | `wattpad` | Wattpad | `social` | `dpi_sni` | `false` | `aws` | Популярная читалка; живой DPI SNI на VNPT и 100% аномалий на FPT |
| 10 | `tumblr` | Tumblr | `social` | `dpi_sni` | `false` | `standalone` | Двойной DNS+SNI на VNPT + новая волна блока в OONI с 10.2026 на FPT/VNPT |
| 11 | `rfa` | Radio Free Asia (RFA) | `news` | `dpi_sni` | `false` | `akamai` | Двойной DNS+SNI по всем 3 ISP (50–72% в OONI) |
| 12 | `voa` | Voice of America (VOA) | `news` | `dpi_sni` | `false` | `akamai` | Двойной DNS+SNI (`voatiengviet.com` и `voanews.com`) |
| 13 | `rfi` | RFI Tiếng Việt | `news` | `dpi_sni` | `false` | `akamai` | Двойной DNS+SNI по всем 3 ISP (65% в OONI) |
| 14 | `luatkhoa` | Luật Khoa Tạp chí | `news` | `dpi_sni` | `false` | `cloudflare` | Крупнейшее независимое правовое медиа VN; двойной DNS+SNI (99% FPT, 87% VNPT) |
| 15 | `pastebin` | Pastebin | `dev` | `dpi_sni` | `false` | `cloudflare` | Популярная утилита разработчиков; 67% аномалий по 3 ISP + живой DPI на VNPT |

### 2.4 Инфраструктурные группы (`infraGroup`) для быстрого скана (раздел 6.3 ТЗ)

| `infraGroup` | Сервисов в VN | Особенность во Вьетнаме | Групповые `testEndpoints` |
|---|---:|---|---|
| `cloudflare` | 14 | SNI DPI на независимых медиа, Medium, Pastebin, GameSpot, Minds, IPFS (без 16 КБ заморозки как в РФ!) | `https://medium.com/`, `https://pastebin.com/`, `https://speed.cloudflare.com/__down?bytes=200000` |
| `standalone` | 12 | Индивидуальная инфраструктура (Roblox, Tumblr, Tor, Pandora, GFN, независимые медиа на WordPress.com/VPS) | Индивидуальные endpoints сервиса |
| `fastly` | 11 | DNS+SNI блоки (BBC, Reddit, Linktree, Haaretz) + геоблоки стримингов (Disney+, Hulu, Peacock, ESPN+, DAZN, BBC iPlayer, TIDAL) | `https://www.bbc.com/`, `https://www.reddit.com/` |
| `akamai` | 7 | Двойной DNS+SNI блок международных вещателей (RFA, VOA, RFI) + геоблоки (PSN, Nintendo, Paramount+, Qobuz) | `https://www.rfa.org/`, `https://www.rfi.fr/` |
| `aws` | 6 | SNI DPI на CloudFront (Wattpad, Change.org, DLive) + геоблоки (Prime Video, Tubi, Pluto TV) | `https://www.wattpad.com/`, `https://www.change.org/` |
| `microsoft` | 2 | Свежий SNI DPI на LinkedIn (10.2026) + геоблок Xbox Cloud Gaming | `https://www.linkedin.com/`, `https://www.xbox.com/en-US/play` |
| `steam` | 1 | Выделенная группа Steam (Akamai/Fastly/Valve CDN): двойной DNS + SNI DPI, живой стенд Reopen | `https://store.steampowered.com/`, `https://steamcommunity.com/`, `https://shared.fastly.steamstatic.com/store_item_assets/steam/apps/730/header.jpg` |
| `google` | 1 | FPT-специфичная DNS/SNI блокировка `groups.google.com` (95% на AS18403; остальной Google открыт) | `https://groups.google.com/` |

*(Сумма по группам сверена программно по JSON: `14 + 12 + 11 + 7 + 6 + 2 + 1 + 1 = 54`.)*

---

## 3. Специфика вьетнамской цензуры («Бамбуковый файрвол», 2024–2026)

### 3.1 Нормативная база: Указ 147/2024 и Указ 327/2026
- **Указ № 147/2024/NĐ-CP** (подписан 09.11.2024, вступил в силу **25.12.2024**, заменил Указ 72/2013): ввёл обязательную верификацию аккаунтов соцсетей по вьетнамскому номеру телефона или ID, жёсткие сроки удаления «нарушающего» контента, требования локального лицензирования онлайн-игр (G1/G2/G4) и локализации данных. Именно конфликт вокруг нелицензированных игр и налогов стал основанием для блокировки **Steam** (май 2024) и принудительной миграции **Roblox** на локального издателя VNG.
- **Указ № 327/2026/NĐ-CP** (принят и вступил в силу **19.08.2026**, в развитие ст. 14 Закона о кибербезопасности): передал оперативные полномочия по блокировке зарубежных платформ спецподразделениям **Министерства общественной безопасности (MPS / Департамент A05)** — обязательная выдача данных за 24 ч (в экстренных случаях за 3 ч), удаление контента за 24 ч (6 ч в экстренных), право на прямое блокирование зарубежных сервисов без локального представительства и блокировку платёжных каналов. Одновременно телеком-рынок максимально консолидирован государством: **Viettel** (Минобороны), **VNPT** (Минфин), **MobiFone** (переведён под прямой контроль MPS) и частный **FPT Telecom**.

### 3.2 Асимметрия провайдеров (главное отличие от российского ТСПУ)
Во Вьетнаме **нет единого централизованного шлюза фильтрации уровня российского ТСПУ**. Распоряжения регуляторов (MIC / ABEI / Cục Viễn thông / MPS A05) каждый провайдер реализует на собственном оборудовании DNS и DPI, из-за чего списки и жёсткость блокировок заметно различаются между сетями. Данные OONI (`2026-05-28` — `2026-11-29`) наглядно демонстрируют эту асимметрию:

| Сервис / Домен | FPT (`AS18403`) | Viettel (`AS7552`) | VNPT (`AS45899`) | MobiFone (`AS131429`) | Практический вывод для сканера Reopen |
|---|---:|---:|---:|---:|---|
| `www.bbc.com` | 93.8% (301/321) | 70.5% (395/560) | 83.7% (200/239) | 6.0% (9/150) | Блокируется на всех 3 проводных ISP |
| `www.roblox.com` | 57.9% (44/76) | 82.9% (58/70) | 90.4% (47/52) | 20.8% (5/24) | Блокируется на всех ISP с 06.2026 |
| `store.steampowered.com` | 21.4% (34/159) | 36.2% (50/138) | 29.9% (26/87)* | 2.1% (1/47) | Эскалация 10–11.2026 (76.7% в 11.2026); живой DNS+SNI |
| `medium.com` | 95.7% (111/116) | 63.0% (68/108) | 82.5% (47/57) | 6.1% (4/66) | Стабильный блок на всех 3 проводных ISP |
| `pastebin.com` | 93.8% (90/96) | 60.5% (69/114) | 83.3% (45/54) | 10.4% (5/48) | Стабильный блок на всех 3 проводных ISP |
| `www.reddit.com` | 3.9% (61/1576) | **47.0% (701/1491)** | 7.9%* (DNS NXDOMAIN) | 11.2% (15/134) | Преимущественно DNS-блок (сильнее на Viettel и VNPT) |
| `www.amnesty.org` | **88.7% (204/230)** | 1.0% (3/298) | **83.2% (129/155)** | 1.6% (2/126) | Блок только на FPT + VNPT (на Viettel открыт) |
| `freedomhouse.org` | 2.8% (3/107) | **72.9% (145/199)** | 0.0% (0/90) | 0.0% (0/61) | Блок только на Viettel (+ 100% ViettelMob) |
| `groups.google.com` | **95.0% (1327/1397)** | 0.5% (6/1306) | 0.5% (11/2122) | — | Блок только на FPT |
| `www.gamespot.com` | **91.6% (76/83)** | 0.0% (0/68) | 0.0% (0/41) | 3.4% (1/29) | Блок только на FPT |
| `linktr.ee` | **88.2% (60/68)** | 33.3% (1/3) | 0.0% (0/11) | — | Преимущественно FPT (эпизодически Viettel) |
| `ipfs.io` | 1.1% (1/92) | **79.2% (103/130)** | 4.0% (3/75) | 0.0% (0/48) | Блок только на Viettel |
| `tor` (bootstrap протокола) | 10.5% (227/2171) | 8.1% (281/3457) | **98.9% (2967/2999)** | 0.8% (8/1022) | Почти тотальный блок узлов Tor именно на VNPT |

*\*Примечание: в OONI часть волонтёров тестирует сеть с настроенным публичным DNS (`1.1.1.1`/`8.8.8.8`), что занижает долю аномалий для чисто DNS-блокировок (например, Reddit на VNPT), а также отражает период затишья Steam до октябрьско-ноябрьской эскалации 2026.*

**Следствие для Reopen (раздел 6.5–6.6 ТЗ):** Каталог VN — это **список кандидатов для сканирования**, а не слепой hostlist! На VNPT `freedomhouse.org` и `gamespot.com` получат статус «Работает без помощи» и не попадут в hostlist `winws2`; на FPT туда не попадёт `ipfs.io`, а на Viettel — `amnesty.org`.

### 3.3 Технический профиль вьетнамского DPI (подтверждено вживую на VNPT `AS45899`)
1. **Двойная блокировка `DNS + TLS SNI`:** Для **13** сервисов (включая Steam, BBC, RFA, VOA, RFI, Luật Khoa, Tumblr, Change.org, Thời Báo, VNTB, Người Việt) VNPT одновременно отдаёт `NXDOMAIN`/пустой ответ на штатном DNS (`203.162.4.190`) **и** тихо отбрасывает (timeout, без TCP RST) `TLS ClientHello` с целевым SNI даже при использовании `1.1.1.1`.
2. **Ловушка IPv6 DNS (урок № 2 из `REOPEN_SPEC.md`):** Вьетнамские роутеры VNPT/FPT/Viettel массово раздают локальный IPv6 DNS (`fe80::1`). Если заменить только IPv4 DNS, Windows продолжает резолвить заблокированные домены через IPv6 DNS роутера и получает отравленный `NXDOMAIN`. Модуль Безопасного DNS Reopen обязан переключать **и IPv4, и IPv6** (`1.1.1.1 / 8.8.8.8` + `2606:4700:4700::1111 / 2001:4860:4860::8888`).
3. **Эффективность минимально инвазивного `winws2`:** На живом стенде VNPT DPI является stateless по SNI и не применяет «заморозку на 16 КБ» (как российское ТСПУ на Cloudflare/Hetzner). Простейшая стратегия с нулевой инвазивностью `--lua-desync=multisplit:pos=1,midsld` (из `C:\zapret\STEAM_ON.cmd`) полностью открывает Steam. При этом на **FPT** осенью 2026 года сообщалось об ужесточении блокировки Steam (вплоть до ограничений по IP отдельных игровых серверов/CDN) — сканер Reopen автоматически проверит прохождение TCP connect и при чистом IP-блоке честно выставит «Нужен VPN».

---

## 4. Подводные кабели ≠ цензура (критическое отличие для сканера Reopen)

Вьетнамские пользователи и экспаты регулярно путают **физические аварии подводных оптоволоконных кабелей** с политической блокировкой **Facebook, YouTube, TikTok, Discord** и зарубежных игровых серверов. Это принципиально разные явления.

### 4.1 Карта международных кабелей Вьетнама (2023–2026)
| Кабель | Статус (2023–2026) | Характер проблем |
|---|---|---|
| **AAG** (Asia-America Gateway) | Старейшая магистраль к США/Гонконгу | Хронические многократные обрывы и аварии питания в 2023–2026; долгие ремонты |
| **APG** (Asia-Pacific Gateway) | Магистраль Азия–Япония/Сингапур | Периодические обрывы и профилактика в 2023–2026 |
| **AAE-1** (Asia-Africa-Europe 1) | Магистраль к Сингапуру/Гонконгу/Европе | Частые отказы сегментов S1.H2 / S1.H5 с задержками ремонтных судов |
| **IA / TGN-IA** (Intra-Asia) | Магистраль к Сингапуру/Гонконгу | Повторяющиеся разрывы одновременно с AAG/AAE-1 |
| **SMW-3** (Sea-Me-We 3) | **Выведен из эксплуатации в 12.2024** | После ~25 лет службы окончательно списан |
| **ADC** (Asia Direct Cable) | Запущен в эксплуатацию (2025) | Крупная новая ёмкость; используется как основной резерв при авариях |
| **SJC2** (Southeast Asia–Japan 2) | Готов к эксплуатации в середине 2025 | Высокая проектная ёмкость (до 126 Тбит/с), но в 2026 также попал в одновременный сбой с AAE-1/AAG/IA |

### 4.2 Хронология аварий и почему это НЕ блокировка
- **2023–2024:** Одновременный выход из строя 4–5 кабелей (AAG, APG, AAE-1, IA, SMW-3) вызывал многомесячные просадки международного канала.
- **2026:** Несмотря на ввод **ADC** и **SJC2**, в 2026 году вновь фиксировалась одновременная авария 4 систем (**SJC2, AAE-1, AAG, IA**), срезавшая **≥30%** внешней пропускной способности Вьетнама (VOV, Tuổi Trẻ, Lao Động).
- **Как проявляется авария кабеля:**
  - Падение скорости, буферизация YouTube/Facebook/TikTok и рост пинга в зарубежных играх **в вечерние часы пик (19:00–23:00 ICT)**;
  - **Внутренние сайты Вьетнама** (Zalo, VnExpress, Shopee, локальные банки) работают на полной скорости;
  - При этом **OONI (`2026-05` — `2026-11`)** показывает практически нулевой процент блокировок для Facebook (**0.3%**, 30/9992), YouTube (**0.1%**, 14/10065), TikTok (**0.7%**, 44/6572), Discord (**0.3%**, 18/6670), Instagram (**0.3%**, 31/10084) и X (**0.3%**, 22/6557).
- **Правило для сканера Reopen (раздел 5.3 п. 8 ТЗ):** Перед вынесением вердикта `throttle` (замедление) сканер **обязан** замерить скорость до нейтрального незаблокированного зарубежного контрольного хоста (например, `speed.cloudflare.com/__down?bytes=200000` или нейтрального узла в Сингапуре/Гонконге). Если одинаково медленно работают **и целевой сервис, и нейтральный зарубежный хост**, Reopen **НЕ классифицирует это как блокировку** и не тратит время на перебор стратегий `winws2`, а честно сообщает пользователю: *«Медленный международный канал (возможна авария подводного кабеля) — обход DPI не ускорит соединение»*.

---

## 5. Проверено и НЕ включено в активный каталог VN (работают / разблокированы / не сетевой блок)

Следуя правилу ТЗ «проверить каждую гипотезу, не верить на слово и не добивать список», все следующие популярные сервисы прошли проверку по OONI (`2026-05` — `2026-11`), живому стенду VNPT (`AS45899`) и источникам 2025–2026 годов и **сознательно исключены** из активного списка блокировок VN:

| Сервис | Категория | Проверенный статус во Вьетнаме (на 28.11.2026) | Эмпирическое доказательство и причина исключения |
|---|---|---|---|
| **Telegram** *(особый статус — зона риска!)* | `messengers` | **Был заблокирован 25.05.2025 — 10.07.2025, затем тихо разблокирован.** Приказ Cục Viễn thông **№ 2312/CVT-CS** от 21.05.2025 (по запросу MPS A05) официально не отозван! | OONI `telegram`: **06.2025 = 1584/1728 (91.7% блок!)** → 07.2025 = 443/1751 → **08.2025–11.2026 = <0.6% аномалий** (12957/13028 OK; FPT 9/2250, Viettel 6/3489, VNPT 13/3103). Живой VNPT: `telegram.org`, `web.telegram.org`, `t.me`, `api.telegram.org` = HTTP 200. **Исключён из активных на 11.2026** (как Roblox в RU), но при повторной активации приказа № 2312/CVT-CS легко возвращается обновлением каталога (`telegram.org`, `web.telegram.org`, `t.me`, `api.telegram.org`, `desktop.telegram.org`). |
| **Facebook / Instagram / Threads** | `social` | **Доступны.** Работают в рамках комплаенса по удалению контента (Указы 147/2024 и 327/2026). | OONI VN: `www.facebook.com` 30/9992 (0.3%), `www.instagram.com` 31/10084 (0.3%). Вечерние лаги = подводные кабели. |
| **YouTube** | `video` | **Доступен.** Нет троттлинга или блокировки как в РФ. | OONI VN: `www.youtube.com` 14/10065 (0.1%); живой VNPT HTTP 200. |
| **TikTok** | `social` | **Доступен.** Регулируется контентно, сетевого бана нет. | OONI VN: `www.tiktok.com` 44/6572 (0.7%); живой VNPT HTTP 200. |
| **Discord** | `messengers` | **Доступен.** Нет сетевого блока (вопреки слухам). | OONI VN: `discord.com` 18/6670 (0.3%); живой VNPT HTTP 200 (`discord.com`, `gateway.discord.gg`). |
| **WhatsApp / Signal / Viber** | `messengers` | **Доступны.** | OONI VN app-тесты: `whatsapp` 65/13044 (0.5%), `signal` 44/13012 (0.3%); web: `viber.com` 8/5347 (0.1%). |
| **X (Twitter)** | `social` | **Доступен.** | OONI VN: `x.com` 22/6557 (0.3%), `twitter.com` 37/10029 (0.4%); живой VNPT HTTP 200. |
| **Twitch / Vimeo / Dailymotion** | `video` | **Доступны.** | OONI VN: `vimeo.com` 7/5361 (0.1%), `www.twitch.tv` 7/321 (2.2%); живой VNPT HTTP 200. |
| **SoundCloud / Spotify / Deezer** | `music` | **Доступны официально.** (Deezer официально поддерживает VN среди 185+ стран.) | OONI VN: `soundcloud.com` 1/252 (0.4%); живой VNPT HTTP 200 на Spotify, Deezer, SoundCloud. |
| **Netflix / Apple TV+ / HBO Max (Max)** | `video` | **Доступны официально.** **HBO Max (`max.com`) официально запущен во Вьетнаме 16.06.2026** (VOV)! | Живой VNPT: `netflix.com` → `/vn-en/` HTTP 200, `max.com` → `hbomax.com` HTTP 200, `tv.apple.com` HTTP 200. |
| **Crunchyroll** | `video` | **Доступен официально с 01.05.2026** через партнёрство с Galaxy Play (VnExpress); сам `crunchyroll.com` отдаёт HTTP 200 (ограничена лишь часть региональных лицензий аниме в ЮВА). | Не является жёстким геоблоком (в отличие от Disney+/Hulu/Prime Video). |
| **Patreon / Quora / Pinterest / Substack / Imgur / DeviantArt / Pixiv / AO3 / ArtStation** | `social` | **Доступны** (возможны редкие WAF-челленджи или точечные сбои, но системного бана нет). | OONI VN: `patreon.com` 4/4684 (0.1%), `quora.com` 7/4731 (0.1%), `pinterest.com` 4/321 (1.2%), `substack.com` 0/427 (0.0%), `imgur.com` 1/329 (0.3%), `archiveofourown.org` 3/257 (1.2%). *(По `artstation.com` выборка OONI мала: 4/6 на FPT, на VNPT TLS OK — статус блока на FPT: «не проверено».)* |
| **Wikipedia (`vi.wikipedia.org`)** | `other` | **Доступна.** | OONI VN: 0/307 (0.0%); живой VNPT HTTP 200. |
| **Корневые домены `wordpress.com` и `blogspot.com`** | `social` | **Корневые домены доступны**; блокируются только конкретные политические/общественные поддомены-блоги (вынесены в `vn-independent-blogs`). | OONI VN: `wordpress.com` 0/288 (0.0%), `blogspot.com` 0/2 (0.0%); при этом `anhbasam.wordpress.com` 69.4% и `danlambaovn.blogspot.com` 71.0% + живой DPI на VNPT. |
| **ChatGPT, Sora, Claude, Gemini, Veo, NotebookLM, Copilot, Perplexity, Midjourney, Grok, Meta AI, Suno** | `ai` | **Все официально поддерживают Вьетнам** и работают без VPN (Вьетнам даже в мировом топ-10 по использованию NotebookLM). | OONI VN: `openai.com` 0/352, `chatgpt.com` 0/357, `claude.ai` 1/372, `gemini.google.com` 0/326; официальные списки поддерживаемых стран OpenAI, Anthropic, Google, Meta. |
| **GitHub, GitLab, Docker, Cloudflare, Hetzner, Vercel, Notion, Figma** | `dev` / `work` | **Доступны напрямую.** Во Вьетнаме нет заморозки 16 КБ на Cloudflare/Hetzner как в РФ. | OONI VN: `github.com` 0/590 (0.0%), `gitlab.com` 0/311 (0.0%); живой VNPT TLS/HTTP 200 по всем доменам. |
| **Epic Games, Riot Games (VNG), EA App, GOG, itch.io, Battle.net, PC Game Pass** | `games` | **Доступны.** Riot работает локально через VNG; PC Game Pass официально запущен в VN. | OONI VN: `epicgames.com` 0/222 (0.0%); живой VNPT TLS/HTTP OK. |
| **HRW, RSF, CPJ, Access Now, EFF, OONI, DW, NYT, Reuters, Guardian** | `news` / `other` | **Не заблокированы в 2026** (вопреки устаревшим статьям прошлых лет!). | OONI VN (05–11.2026): `www.hrw.org` 1/1132 (0.1%), `rsf.org` 1/779 (0.1%), `cpj.org` 2/913 (0.2%), `accessnow.org` 0/390 (0.0%), `eff.org` 0/394 (0.0%), `dw.com` 0/482 (0.0%); живой VNPT HTTP 200! |
| **Сайты VPN (Proton, NordVPN, ExpressVPN, Surfshark, Mullvad, Psiphon, Lantern, `torproject.org`)** | `other` | **Веб-сайты и скачивание доступны!** (В отличие от РФ; заблокирован именно протокол/bootstrap самой сети Tor на VNPT.) | OONI VN: `proton.me` 1.0%, `protonvpn.com` 2.2%, `nordvpn.com` 0.2%, `expressvpn.com` 0.5%, `surfshark.com` 0.2%, `mullvad.net` 0.5%, `psiphon.ca` 0.4% (app `psiphon` 1.2%), `torproject.org` 1.6%. |
| **Archive.org (Wayback Machine)** | `other` | **Доступен** (единичные аномалии, не системная блокировка). | OONI VN: 22/314 (7.0%, в основном кратковременные сбои); живой VNPT HTTP 200. |
| **iCloud Private Relay** | `other` | **Официально доступен во Вьетнаме.** | Вьетнам в списке поддерживаемых стран Apple; APNIC фиксирует активный трафик из VN. |
| **Stripe / Wise / PayPal / криптобиржи (Binance, OKX, Bybit)** | `work` | **Не являются сетевой блокировкой ISP** — это ограничения валютного и финансового регулирования Госбанка Вьетнама (SBV) и пилота по криптоактивам (Постановление 05 / Указ 284). | Сайты открываются напрямую (живой VNPT `stripe.com` HTTP 200); VPN не решает требования юрлица/KYC. |
| **Carrd (`carrd.co`)** | `social` | **Статус «не проверено»** — в OONI всего 5 измерений на FPT (4/5), на VNPT открывается (TLS OK). | Недостаточно данных для включения без подтверждения на ≥2 ISP или крупной выборки. |

---

## 6. Сводная таблица подтверждённого каталога VN (54 сервиса)

### 6.1 Игры и игровые платформы (`games` — 7 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Доказательства и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 1 | `steam` | Steam / Steam | `dpi_sni` | `false` | `2024-05` | `steam` | `tls` | **1** | MIC/ABEI (07.05.2024); эскалация 09–11.2026 (OONI 11.2026: 66/86 = 76.7%, `steamcommunity.com` 82.6%, `steamstatic`/`steamcontent` 100% на FPT); **живой VNPT**: DNS NXDOMAIN + `CONFIRMED_DPI_SNI` (лечится Safe DNS IPv4+v6 + `winws2 multisplit:pos=1,midsld`; при IP-блоке CDN на FPT — резервный VPN) |
| 2 | `roblox` | Roblox (глобальный) / Roblox (Global) | `dpi_sni` | `false` | `2026-06` | `standalone` | `tls` | **2** | OONI VN (скачок с 0% в 04.2026 до 62.4% в 06.2026 и 87.2% в 11.2026; `www.roblox.com` 154/222 по 4 ISP, `roblox.com` 22/22 = 100%); **живой VNPT**: `CONFIRMED_DPI_SNI` (принудительный перевод на урезанный Roblox VNG) |
| 3 | `gamespot` | GameSpot / GameFAQs / GameSpot / GameFAQs | `dpi_sni` | `false` | `2024-01` | `cloudflare` | `tls` | — | OONI VN (с 01.2024: 111/252; 05–11.2026: **FPT 76/83 = 91.6%**, открыт на VNPT/Viettel); gamelade.vn (2024) |
| 4 | `playstation` | PlayStation Store (PSN) / PlayStation Store (PSN) | `geo_block` | `true` | `не проверено` | `akamai` | `tls` | — | Sony PlayStation (Вьетнам отсутствует в списке поддерживаемых регионов PSN; цифровая витрина и локальные карты не поддерживаются) |
| 5 | `nintendo` | Nintendo eShop / Nintendo eShop | `geo_block` | `true` | `не проверено` | `akamai` | `tls` | — | Nintendo (официально «Nintendo eShop is not currently available in your country/region» для VN; `nintendo.com` редиректит на `/region-selector/`) |
| 6 | `xbox-cloud-gaming` | Xbox Cloud Gaming (xCloud) / Xbox Cloud Gaming (xCloud) | `geo_block` | `true` | `не проверено` | `microsoft` | `tls` | — | Microsoft Xbox Supported Regions (PC Game Pass в VN работает, но Xbox Cloud Gaming и консольный Store в VN не поддерживаются) |
| 7 | `geforce-now` | GeForce NOW (Global) / GeForce NOW (Global) | `geo_block` | `true` | `не проверено` | `standalone` | `tls` | — | **Живой VNPT**: `play.geforcenow.com` редиректит на `/mall/` («is not available in your...»); прямое облако NVIDIA в VN недоступно без VPN или стороннего Alliance Partner |

### 6.2 Соцсети, блоги и сообщества (`social` — 9 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Доказательства и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 8 | `reddit` | Reddit / Reddit | `dns` | `false` | `2025-01` | `fastly` | `tls` | **3** | Тихий ISP-блок с 01.2025 (`r/VietNam`); OONI VN: **Viettel 701/1491 (47.0%, `blocking=dns`)**, VNPT 177/2244, MobiFone 15/134; **живой VNPT**: `www.reddit.com` DNS NXDOMAIN на `203.162.4.190` (через `1.1.1.1` открывается; на Viettel местами докручивается SNI-обходом) |
| 9 | `medium` | Medium / Medium | `dpi_sni` | `false` | `2020-03` | `cloudflare` | `tls` | **4** | OONI VN: `medium.com` **230/347 (66.3%)** — FPT 95.7%, VNPT 82.5%, Viettel 63.0% (+ `cdn-client.medium.com` и `miro.medium.com` на FPT); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 10 | `linkedin` | LinkedIn / LinkedIn | `dpi_sni` | `false` | `2026-10` | `microsoft` | `tls` | **5** | Свежий блок с середины 10.2026 (`vietnamdevs.com`, `duandigi.com`, `syntellix.io.vn`); OONI VN: с 0.1% в 09.2026 до **32/91 (35.2%) в 11.2026**, FPT `http-failure`; **живой VNPT**: `www.linkedin.com` `CONFIRMED_DPI_SNI` |
| 11 | `wattpad` | Wattpad / Wattpad | `dpi_sni` | `false` | `не проверено` | `aws` | `tls` | **9** | **Живой VNPT**: `www.wattpad.com` `CONFIRMED_DPI_SNI` (CloudFront); OONI VN: `wattpad.com` FPT 5/5 (100%); массовые подтверждения в VN СМИ (CellphoneS, Viettablet, Tinh Tế) |
| 12 | `tumblr` | Tumblr / Tumblr | `dpi_sni` | `false` | `2026-10` | `standalone` | `tls` | **10** | **Живой VNPT**: `www.tumblr.com` и `tumblr.com` — двойной DNS NXDOMAIN + `CONFIRMED_DPI_SNI`; OONI VN: резкий рост в 10–11.2026 (0/34 в 09.2026 → 26/67 в 11.2026, FPT 31.9%, VNPT 19.2%) |
| 13 | `change-org` | Change.org / Change.org | `dpi_sni` | `false` | `не проверено` | `aws` | `tls` | — | **Живой VNPT**: двойной DNS NXDOMAIN + `CONFIRMED_DPI_SNI`; OONI VN (2024–2026): **135/400 (33.8%)** по всем 3 ISP (Viettel 41.4%, VNPT 39.1%, FPT 31.4%) |
| 14 | `linktree` | Linktree / Linktree | `dpi_sni` | `false` | `2025-09` | `fastly` | `tls` | — | OONI VN (с 09.2025; 05–11.2026: **FPT 60/68 = 88.2%**, в 11.2026 6/6); `r/VietNam` (фильтрация ссылочных агрегаторов ISP) |
| 15 | `minds` | Minds / Minds | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | **Живой VNPT**: `www.minds.com` `CONFIRMED_DPI_SNI`; OONI VN: **102/176 (58.0%)** — FPT 90.8%, VNPT 91.7%; Sinar Project iMAP |
| 16 | `vn-independent-blogs` | Заблокированные блоги WordPress / Blogspot / Blocked WordPress & Blogspot Blogs | `dpi_sni` | `false` | `не проверено` | `standalone` | `tls` | — | Корневые `wordpress.com` и `blogspot.com` открыты, но конкретные вьетнамские общественные блоги (`anhbasam.wordpress.com`, `doithoaionline.wordpress.com`, `danlambaovn.blogspot.com` и др.) стабильно блокируются: OONI **69–71%** по 3 ISP + **живой VNPT** `CONFIRMED_DPI_SNI` |

### 6.3 Видео и стриминг (`video` — 11 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Доказательства и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 17 | `disney-plus` | Disney+ / Disney+ | `geo_block` | `true` | `не проверено` | `fastly` | `tls` | **7** | **Живой VNPT**: редирект на `disneyplus.com/welcome/unavailable` («Sorry, Disney+ is not available in your region»); SGGP / FlixPatrol |
| 18 | `prime-video` | Amazon Prime Video / Amazon Prime Video | `geo_block` | `true` | `2023-11` | `aws` | `tls` | **8** | Официальный уход из Вьетнама в конце 10 — 11.2023 из-за Указа 71 (VnExpress); **живой VNPT**: редирект на `primevideo.com/servicerestricted` |
| 19 | `hulu` | Hulu / Hulu | `geo_block` | `true` | `не проверено` | `fastly` | `tls` | — | **Живой VNPT**: редирект на `disneyplus.com/welcome/unavailable`; строго США |
| 20 | `paramount-plus` | Paramount+ / Paramount+ | `geo_block` | `true` | `не проверено` | `akamai` | `tls` | — | **Живой VNPT**: `HTTP 406 Not Acceptable` на границе; официально не запущен во Вьетнаме |
| 21 | `peacock` | Peacock TV / Peacock TV | `geo_block` | `true` | `не проверено` | `fastly` | `tls` | — | **Живой VNPT**: редирект на `peacocktv.com/unavailable` («unavailable in your region»); строго США |
| 22 | `espn-plus` | ESPN+ / ESPN+ | `geo_block` | `true` | `не проверено` | `fastly` | `tls` | — | **Живой VNPT**: `HTTP 403` редирект на `plus.espn.com/denied` (`Access Denied`); строго США |
| 23 | `dazn` | DAZN / DAZN | `geo_block` | `true` | `не проверено` | `fastly` | `tls` | — | DAZN Territory Policy (отсутствует локальный спортивный сервис в VN; региональные трансляции геоблокируются) |
| 24 | `bbc-iplayer` | BBC iPlayer / BBC iPlayer | `geo_block` | `true` | `не проверено` | `fastly` | `tls` | — | Двойное ограничение: домен `www.bbc.co.uk` DPI-блокируется VNPT/FPT (OONI 88.6% FPT / 77.8% VNPT + живой DPI) **плюс** сам iPlayer строго UK-only → требуется VPN |
| 25 | `tubi` | Tubi TV / Tubi TV | `geo_block` | `true` | `не проверено` | `aws` | `tls` | — | **Живой VNPT**: редирект на `gdpr.tubi.tv` («Unfortunately, we're not currently available in your area») |
| 26 | `pluto-tv` | Pluto TV / Pluto TV | `geo_block` | `true` | `не проверено` | `aws` | `tls` | — | **Живой VNPT**: редирект на `pluto.tv/intl/` («Pluto TV is not available in your location») |
| 27 | `dlive` | DLive / DLive | `dpi_sni` | `false` | `не проверено` | `aws` | `tls` | — | **Живой VNPT**: `dlive.tv` `CONFIRMED_DPI_SNI` (CloudFront); OONI VN: **107/311 (34.4%)** по всем 3 ISP (Viettel 45.5%, VNPT 44.1%, FPT 28.9%) |

### 6.4 Музыка и аудио (`music` — 3 сервиса)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Доказательства и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 28 | `tidal` | TIDAL / TIDAL | `geo_block` | `true` | `не проверено` | `fastly` | `tls` | — | TIDAL Supported Countries (Вьетнам не поддерживается; живой VNPT получает `HTTP 403`; регистрация только через VPN) |
| 29 | `qobuz` | Qobuz / Qobuz | `geo_block` | `true` | `не проверено` | `akamai` | `tls` | — | **Живой VNPT**: `HTTP 403 Access Denied` на Akamai (`errors.edgesuite.net`); строгое геоограничение IP VN (подтверждено `vnav.vn`) |
| 30 | `pandora` | Pandora / Pandora | `geo_block` | `true` | `не проверено` | `standalone` | `tls` | — | **Живой VNPT**: редирект на `pandora.com/restricted`; строго США |

### 6.5 Новости, международные вещатели и правозащита (`news` — 20 сервисов)

| # | `id` | Название (RU / EN) | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Доказательства и примечания |
|---:|---|---|---|---|---|---|---|---|---|
| 31 | `bbc` | BBC News / BBC Tiếng Việt / BBC News (Vietnamese) | `dpi_sni` | `false` | `не проверено` | `fastly` | `tls` | **6** | ONI/OONI (блокируется с 2000-х); OONI 2026: `www.bbc.com` **905/1270 (71.3%)** (FPT 93.8%, VNPT 83.7%, Viettel 70.5%); **живой VNPT**: DNS NXDOMAIN + `CONFIRMED_DPI_SNI` |
| 32 | `rfa` | Radio Free Asia (RFA) / Radio Free Asia (RFA) | `dpi_sni` | `false` | `не проверено` | `akamai` | `tls` | **11** | ONI/OONI; OONI 2026: `www.rfa.org` **397/799 (49.7%)** (Viettel 71.6%, VNPT 48.4%, FPT 37.3%); **живой VNPT**: DNS NXDOMAIN + `CONFIRMED_DPI_SNI` |
| 33 | `voa` | Voice of America (VOA) / Voice of America (VOA) | `dpi_sni` | `false` | `не проверено` | `akamai` | `tls` | **12** | ONI/OONI; OONI 2026: `www.voatiengviet.com` **175/347 (50.4%)** по 3 ISP + `www.voanews.com` (FPT/VNPT); **живой VNPT**: DNS NXDOMAIN + `CONFIRMED_DPI_SNI` |
| 34 | `rfi` | RFI Tiếng Việt / RFI Vietnamese | `dpi_sni` | `false` | `не проверено` | `akamai` | `tls` | **13** | OONI 2026: `www.rfi.fr` **304/467 (65.1%)** (FPT 83.0%, Viettel 79.6%, VNPT 44.6%), `vi.rfi.fr` 46.0%; **живой VNPT**: DNS NXDOMAIN + `CONFIRMED_DPI_SNI` |
| 35 | `luatkhoa` | Luật Khoa Tạp chí / Luat Khoa Magazine | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | **14** | iMAP / OONI 2026: `www.luatkhoa.com` **230/369 (62.3%)** (FPT 99.0%, VNPT 87.0%, Viettel 46.7%); **живой VNPT**: DNS NXDOMAIN + `CONFIRMED_DPI_SNI` (`luatkhoa.com` и `luatkhoa.org`) |
| 36 | `the-vietnamese` | The Vietnamese Magazine / The Vietnamese Magazine | `dpi_sni` | `false` | `не проверено` | `standalone` | `tls` | — | OONI 2026: `www.thevietnamese.org` **132/353 (37.4%)** (VNPT 76.8%, FPT 33.7%, Viettel 32.6%); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 37 | `the88project` | The 88 Project / The 88 Project | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | OONI 2026: `the88project.org` **297/425 (69.9%)** (FPT 92.9%, Viettel 84.2%, VNPT 72.2%); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 38 | `amnesty` | Amnesty International / Amnesty International | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | OONI 2026: `www.amnesty.org` **338/809 (41.8%)** — FPT 88.7%, VNPT 83.2% (открыт на Viettel); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 39 | `freedom-house` | Freedom House / Freedom House | `dpi_sni` | `false` | `не проверено` | `standalone` | `tls` | — | OONI 2026: `freedomhouse.org` **148/457 (32.4%)** — **Viettel 145/199 (72.9%) + ViettelMob 11/11 (100%)** (на VNPT/FPT открыт) |
| 40 | `thoibao` | Thời Báo (thoibao.de) / Thoi Bao (thoibao.de) | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | OONI 2026: `thoibao.com` **273/431 (63.3%)** (FPT 93.0%, VNPT 79.5%, Viettel 61.1%); **живой VNPT**: `thoibao.de` (DNS NXDOMAIN + `CONFIRMED_DPI_SNI`) и `thoibao.com` (`CONFIRMED_DPI_SNI`) |
| 41 | `vietnam-thoibao` | Việt Nam Thời Báo (VNTB) / Vietnam Thoi Bao (VNTB) | `dpi_sni` | `false` | `не проверено` | `standalone` | `tls` | — | OONI 2026: `vietnamthoibao.org` **260/399 (65.2%)** (FPT 95.1%, VNPT 79.7%, Viettel 63.7%); **живой VNPT**: DNS NXDOMAIN + `CONFIRMED_DPI_SNI` |
| 42 | `sbtn` | SBTN / SBTN (Saigon Broadcasting TV) | `dpi_sni` | `false` | `не проверено` | `standalone` | `tls` | — | OONI 2026: `www.sbtn.tv` **236/356 (66.3%)** (FPT 91.8%, VNPT 73.5%, Viettel 66.9%); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 43 | `nguoi-viet` | Người Việt Daily News / Nguoi Viet Daily News | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | OONI 2026: `www.nguoi-viet.com` **283/428 (66.1%)** (FPT 92.9%, VNPT 81.3%, Viettel 65.8%); **живой VNPT**: DNS NXDOMAIN + `CONFIRMED_DPI_SNI` |
| 44 | `vietbao` | Việt Báo / Viet Bao | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | OONI 2026: `vietbao.com` **280/429 (65.3%)** (FPT 93.5%, VNPT 84.7%, Viettel 63.6%); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 45 | `baotiengdan` | Báo Tiếng Dân / Bao Tieng Dan | `dpi_sni` | `false` | `не проверено` | `standalone` | `tls` | — | OONI 2026: `baotiengdan.com` **314/447 (70.2%)** (FPT 91.3%, Viettel 74.7%, VNPT 71.4%); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 46 | `danchimviet` | Đàn Chim Việt / Dan Chim Viet | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | OONI 2026: `www.danchimviet.info` **278/429 (64.8%)** (FPT 87.4%, VNPT 78.9%, Viettel 68.9%); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 47 | `bpsos` | BPSOS (Boat People SOS) / BPSOS (Boat People SOS) | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | OONI 2026: `www.bpsos.org` **199/414 (48.1%)** (FPT 91.2%, VNPT 85.9%, Viettel 21.2%); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 48 | `vnhrnet` | Vietnam Human Rights Network / Defend the Defenders | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | OONI 2026: `vnhrnet.org` **225/385 (58.4%)**, `vietnamhumanrights.net` 41.7%, `vietnamhumanrightsdefenders.net` 36.7%; **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 49 | `haaretz` | Haaretz / Haaretz | `dpi_sni` | `false` | `не проверено` | `fastly` | `tls` | — | OONI 2026: `www.haaretz.com` **157/417 (37.6%)** + 2 confirmed (FPT 92.2%, VNPT 64.9%); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 50 | `taz-de` | Die Tageszeitung (taz.de) / Die Tageszeitung (taz.de) | `dpi_sni` | `false` | `не проверено` | `standalone` | `tls` | — | OONI 2026: `taz.de` **150/373 (40.2%)** (FPT 95.0%, VNPT 72.2%); **живой VNPT**: `CONFIRMED_DPI_SNI` |

### 6.6 Разработка, работа и приватность (`dev`, `work`, `other` — 4 сервиса)

| # | `id` | Название (RU / EN) | Категория | Тип (`block`) | `vpnOnly` | С (`since`) | `infraGroup` | Протоколы | `pinRank` | Доказательства и примечания |
|---:|---|---|---|---|---|---|---|---|---|---|
| 51 | `pastebin` | Pastebin / Pastebin | `dev` | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | **15** | OONI 2026: `pastebin.com` **209/312 (67.0%)** (FPT 93.8%, VNPT 83.3%, Viettel 60.5%); **живой VNPT**: `CONFIRMED_DPI_SNI` |
| 52 | `ipfs-gateway` | IPFS Public Gateway (`ipfs.io`) / IPFS Public Gateway (`ipfs.io`) | `dev` | `dpi_sni` | `false` | `не проверено` | `cloudflare` | `tls` | — | OONI 2026: `ipfs.io` **Viettel 103/130 (79.2%)** (Viettel-специфичная блокировка; на VNPT/FPT открыт) |
| 53 | `google-groups` | Google Groups / Google Groups | `work` | `dpi_sni` | `false` | `не проверено` | `google` | `tls` | — | OONI 2026: `groups.google.com` **FPT 1327/1397 (95.0%, `dns` + `http-failure`)** (FPT-специфичная блокировка; на VNPT/Viettel открыт) |
| 54 | `tor-project` | Сеть Tor (подключение / мосты) / Tor Network (Bootstrap / Bridges) | `other` | `ip_block` | `true` | `не проверено` | `standalone` | `tls` | — | OONI `tor` (05–11.2026): **VNPT 2967/2999 (98.9% блок!)**, Viettel 8.1%, FPT 10.5%; `torsf` 62.9%. Веб-сайт `torproject.org` открыт (1.6%), но bootstrap самой сети режется → нужны мосты obfs4/WebTunnel или VPN |

---

## 7. Структурированное приложение данных (готово к объединению в `catalogs/services.json`)

> Формат полностью совместим с разделом 6.2 ТЗ (`REOPEN_SPEC.md`) и с `docs/research/catalog-ru.md`. Общие с `RU` сервисы используют идентичные `id` (`steam`, `roblox`, `reddit`, `medium`, `linkedin`, `wattpad`, `bbc`, `disney-plus`, `prime-video`, `tidal`, `playstation`, `nintendo`, `geforce-now`, `pastebin`, `tor-project`) для бесшовного объединения в единый многострановой `catalogs/services.json`. Для всех `testEndpoints`, где фактический размер тела `≥128 КБ` не замерялся отдельно, требуется валидация размера при сборке продакшн-каталога (`размер ≥128 КБ: не проверено`, кроме проверенного ассета Steam и контрольного файла Cloudflare).

```json
{
  "schemaVersion": "1.0.0",
  "region": "VN",
  "updatedAt": "2026-11-28",
  "verifiedCount": 54,
  "infraGroups": [
    {
      "id": "steam",
      "name": "Steam (Valve / Akamai / Fastly)",
      "testEndpoints": [
        "https://store.steampowered.com/",
        "https://steamcommunity.com/",
        "https://shared.fastly.steamstatic.com/store_item_assets/steam/apps/730/header.jpg"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "cloudflare",
      "name": "Cloudflare CDN",
      "testEndpoints": [
        "https://medium.com/",
        "https://pastebin.com/",
        "https://speed.cloudflare.com/__down?bytes=200000"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "fastly",
      "name": "Fastly CDN",
      "testEndpoints": [
        "https://www.bbc.com/",
        "https://www.reddit.com/"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "akamai",
      "name": "Akamai CDN",
      "testEndpoints": [
        "https://www.rfa.org/",
        "https://www.rfi.fr/"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "aws",
      "name": "Amazon AWS / CloudFront",
      "testEndpoints": [
        "https://www.wattpad.com/",
        "https://www.change.org/"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "microsoft",
      "name": "Microsoft / LinkedIn",
      "testEndpoints": [
        "https://www.linkedin.com/",
        "https://www.xbox.com/en-US/play"
      ],
      "protocols": ["tls"]
    },
    {
      "id": "google",
      "name": "Google Services (Groups)",
      "testEndpoints": [
        "https://groups.google.com/"
      ],
      "protocols": ["tls"]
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
      "id": "steam",
      "name_ru": "Steam",
      "name_en": "Steam",
      "name": { "ru": "Steam", "en": "Steam" },
      "icon": "gamepad-2",
      "category": "games",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2024-05",
      "source": "https://vnexpress.net/ (подтверждение MIC/ABEI 07.05.2024); https://explorer.ooni.org/country/VN (11.2026: store.steampowered.com 66/86, steamcommunity.com 19/23); живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI, обход через C:\\zapret\\STEAM_ON.cmd)",
      "pinRank": 1,
      "infraGroup": "steam",
      "domains": [
        "steampowered.com",
        "store.steampowered.com",
        "steamcommunity.com",
        "steamstatic.com",
        "shared.fastly.steamstatic.com",
        "steamcontent.com",
        "steamusercontent.com",
        "steamserver.net",
        "steam-chat.com",
        "steamcdn-a.akamaihd.net",
        "api.steampowered.com",
        "checkout.steampowered.com",
        "help.steampowered.com"
      ],
      "testEndpoints": [
        "https://store.steampowered.com/",
        "https://steamcommunity.com/",
        "https://shared.fastly.steamstatic.com/store_item_assets/steam/apps/730/header.jpg",
        "https://steamcdn-a.akamaihd.net/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "2024-05",
          "source": "https://explorer.ooni.org/country/VN (05.2024; эскалация 10–11.2026)",
          "pinRank": 1
        }
      },
      "notes": "Двойная блокировка DNS (NXDOMAIN) + TLS SNI DPI на VNPT/Viettel/FPT. Подтверждённый живой стенд Reopen: Safe DNS IPv4+IPv6 + winws2 --lua-desync=multisplit:pos=1,midsld. При IP-блоке отдельных CDN на FPT осенью 2026 сканер может предложить VPN."
    },
    {
      "id": "roblox",
      "name_ru": "Roblox (глобальный)",
      "name_en": "Roblox (Global)",
      "name": { "ru": "Roblox (глобальный)", "en": "Roblox (Global)" },
      "icon": "gamepad-2",
      "category": "games",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2026-06",
      "source": "https://explorer.ooni.org/country/VN (www.roblox.com 154/222 = 69.4% по 4 ISP, 11.2026: 34/39 = 87.2%; roblox.com 22/22 = 100%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "pinRank": 2,
      "infraGroup": "standalone",
      "domains": [
        "roblox.com",
        "www.roblox.com",
        "auth.roblox.com",
        "apis.roblox.com",
        "rbxcdn.com",
        "tr.rbxcdn.com",
        "thumbnails.roblox.com",
        "create.roblox.com"
      ],
      "testEndpoints": [
        "https://www.roblox.com/",
        "https://apis.roblox.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "2026-06",
          "source": "https://explorer.ooni.org/country/VN (06.2026–11.2026)",
          "pinRank": 2
        }
      },
      "notes": "С 06.2026 ISP (Viettel, VNPT, FPT) блокируют глобальный roblox.com для принудительного перевода на локализованный клиент Roblox VNG с жёсткими лимитами. Для смены региона аккаунта может дополнительно требоваться VPN. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "gamespot",
      "name_ru": "GameSpot / GameFAQs",
      "name_en": "GameSpot / GameFAQs",
      "name": { "ru": "GameSpot / GameFAQs", "en": "GameSpot / GameFAQs" },
      "icon": "gamepad-2",
      "category": "games",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2024-01",
      "source": "https://explorer.ooni.org/country/VN (с 01.2024: 111/252; 05–11.2026: FPT AS18403 76/83 = 91.6%); https://gamelade.vn/",
      "infraGroup": "cloudflare",
      "domains": [
        "gamespot.com",
        "www.gamespot.com",
        "gamefaqs.gamespot.com",
        "static.gamespot.com"
      ],
      "testEndpoints": [
        "https://www.gamespot.com/",
        "https://gamefaqs.gamespot.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "2024-01",
          "source": "https://explorer.ooni.org/country/VN (FPT AS18403)"
        }
      },
      "notes": "Преимущественно FPT-специфичная блокировка (на VNPT и Viettel в 11.2026 открывается напрямую). Размер ≥128 КБ: не проверено."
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
      "since": "не проверено",
      "source": "https://www.playstation.com/ (Вьетнам официально не поддерживается как регион PSN Store)",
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
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.playstation.com/ (VN не поддерживается)"
        }
      },
      "notes": "Отсутствие локального региона PSN во Вьетнаме; для регистрации и покупок требуется зарубежный регион (US/SG/HK) и подарочные карты."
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
      "since": "не проверено",
      "source": "https://www.nintendo.com/ (официально eShop недоступен для региона Вьетнам; живой редирект на /region-selector/)",
      "infraGroup": "akamai",
      "domains": [
        "nintendo.com",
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
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.nintendo.com/ (VN не поддерживается)"
        }
      }
    },
    {
      "id": "xbox-cloud-gaming",
      "name_ru": "Xbox Cloud Gaming (xCloud)",
      "name_en": "Xbox Cloud Gaming (xCloud)",
      "name": { "ru": "Xbox Cloud Gaming (xCloud)", "en": "Xbox Cloud Gaming (xCloud)" },
      "icon": "cloud",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.xbox.com/en-US/regions (PC Game Pass поддерживается в VN, но Xbox Cloud Gaming и консольный Xbox Store не поддерживаются)",
      "infraGroup": "microsoft",
      "domains": [
        "play.xbox.com",
        "xbox.com",
        "gssv-play-prodxhome.xboxlive.com",
        "xhome.gssv-play-prod.xboxlive.com"
      ],
      "testEndpoints": [
        "https://www.xbox.com/en-US/play",
        "https://play.xbox.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.xbox.com/en-US/regions"
        }
      }
    },
    {
      "id": "geforce-now",
      "name_ru": "GeForce NOW (Global)",
      "name_en": "GeForce NOW (Global)",
      "name": { "ru": "GeForce NOW (Global)", "en": "GeForce NOW (Global)" },
      "icon": "cloud",
      "category": "games",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://play.geforcenow.com/ (живой тест VNPT AS45899 28.11.2026: редирект /mall/ с сообщением «is not available in your...»)",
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
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://play.geforcenow.com/ (живой тест VN 28.11.2026)"
        }
      },
      "notes": "Прямой сервис NVIDIA в VN не работает (геоблок); доступны лишь сторонние Alliance Partners (Сингапур/Тайвань) либо VPN."
    },
    {
      "id": "reddit",
      "name_ru": "Reddit",
      "name_en": "Reddit",
      "name": { "ru": "Reddit", "en": "Reddit" },
      "icon": "message-square",
      "category": "social",
      "block": "dns",
      "vpnOnly": false,
      "since": "2025-01",
      "source": "https://explorer.ooni.org/country/VN (www.reddit.com: Viettel 701/1491 = 47.0% blocking=dns, VNPT 177/2244, MobiFone 15/134); живой тест VNPT DNS 203.162.4.190 (NXDOMAIN); https://www.reddit.com/r/VietNam/",
      "pinRank": 3,
      "infraGroup": "fastly",
      "domains": [
        "reddit.com",
        "www.reddit.com",
        "old.reddit.com",
        "sh.reddit.com",
        "i.redd.it",
        "v.redd.it",
        "preview.redd.it",
        "redditstatic.com",
        "redditmedia.com",
        "oauth.reddit.com"
      ],
      "testEndpoints": [
        "https://www.reddit.com/",
        "https://old.reddit.com/",
        "https://www.redditstatic.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dns",
          "since": "2025-01",
          "source": "https://explorer.ooni.org/country/VN (01.2025–11.2026)",
          "pinRank": 3
        }
      },
      "notes": "Первично DNS-подмена (NXDOMAIN на VNPT и Viettel); на части узлов Viettel дополнительно встречается SNI-фильтрация — сканер Reopen после включения Безопасного DNS автоматически перепроверит TLS и при необходимости подключит winws2. Размер ≥128 КБ: не проверено."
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
      "since": "2020-03",
      "source": "https://explorer.ooni.org/country/VN (medium.com 230/347 = 66.3%: FPT 95.7%, VNPT 82.5%, Viettel 63.0%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "pinRank": 4,
      "infraGroup": "cloudflare",
      "domains": [
        "medium.com",
        "miro.medium.com",
        "cdn-client.medium.com",
        "cdn-static-1.medium.com",
        "glyph.medium.com"
      ],
      "testEndpoints": [
        "https://medium.com/",
        "https://miro.medium.com/",
        "https://cdn-client.medium.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "2020-03",
          "source": "https://explorer.ooni.org/country/VN (с 03.2020)",
          "pinRank": 4
        }
      },
      "notes": "Стабильная блокировка с 03.2020 по всем трём проводным ISP; FPT также режет CDN-домены miro.medium.com и cdn-client.medium.com. Размер ≥128 КБ: не проверено."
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
      "since": "2026-10",
      "source": "https://explorer.ooni.org/country/VN (www.linkedin.com: 0.1% в 09.2026 → 32/91 = 35.2% в 11.2026, FPT http-failure); живой тест VNPT AS45899 28.11.2026 (DPI SNI); https://vietnamdevs.com/",
      "pinRank": 5,
      "infraGroup": "microsoft",
      "domains": [
        "linkedin.com",
        "www.linkedin.com",
        "licdn.com",
        "static.licdn.com",
        "media.licdn.com"
      ],
      "testEndpoints": [
        "https://www.linkedin.com/",
        "https://static.licdn.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "2026-10",
          "source": "https://explorer.ooni.org/country/VN (10–11.2026)",
          "pinRank": 5
        }
      },
      "notes": "Свежая блокировка с середины октября 2026 на FPT и VNPT (Viettel преимущественно доступен); живой тест VNPT подтверждает чистый TLS SNI timeout при нормальном DNS. Размер ≥128 КБ: не проверено."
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
      "source": "https://explorer.ooni.org/country/VN (wattpad.com FPT 5/5 = 100%); живой тест VNPT AS45899 28.11.2026 (www.wattpad.com DPI SNI); https://cellphones.com.vn/",
      "pinRank": 9,
      "infraGroup": "aws",
      "domains": [
        "wattpad.com",
        "www.wattpad.com",
        "api.wattpad.com",
        "img.wattpad.com"
      ],
      "testEndpoints": [
        "https://www.wattpad.com/",
        "https://api.wattpad.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (живой тест VNPT 28.11.2026)",
          "pinRank": 9
        }
      },
      "notes": "Живой тест VNPT подтверждает TLS SNI DPI на www.wattpad.com (CloudFront). Точный месяц начала общестрановой фильтрации: не проверено. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "tumblr",
      "name_ru": "Tumblr",
      "name_en": "Tumblr",
      "name": { "ru": "Tumblr", "en": "Tumblr" },
      "icon": "hash",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2026-10",
      "source": "https://explorer.ooni.org/country/VN (www.tumblr.com: 0/34 в 09.2026 → 16/46 в 10.2026 → 26/67 в 11.2026; FPT 31.9%, VNPT 19.2%); живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI)",
      "pinRank": 10,
      "infraGroup": "standalone",
      "domains": [
        "tumblr.com",
        "www.tumblr.com",
        "assets.tumblr.com",
        "64.media.tumblr.com",
        "txmblr.com"
      ],
      "testEndpoints": [
        "https://www.tumblr.com/",
        "https://assets.tumblr.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "2026-10",
          "source": "https://explorer.ooni.org/country/VN (волна 10–11.2026)",
          "pinRank": 10
        }
      },
      "notes": "Блокировался эпизодически и ранее; текущая активная волна на VNPT/FPT зафиксирована с 10.2026 (двойной DNS NXDOMAIN + DPI SNI на VNPT). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "change-org",
      "name_ru": "Change.org",
      "name_en": "Change.org",
      "name": { "ru": "Change.org", "en": "Change.org" },
      "icon": "megaphone",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.change.org 135/400 = 33.8%: Viettel 41.4%, VNPT 39.1%, FPT 31.4%; активен в 2024–2026); живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI)",
      "infraGroup": "aws",
      "domains": [
        "change.org",
        "www.change.org",
        "assets.change.org"
      ],
      "testEndpoints": [
        "https://www.change.org/",
        "https://assets.change.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (2024–2026)"
        }
      },
      "notes": "Двойная блокировка DNS NXDOMAIN + TLS SNI DPI на VNPT и фильтрация на Viettel/FPT. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "linktree",
      "name_ru": "Linktree",
      "name_en": "Linktree",
      "name": { "ru": "Linktree", "en": "Linktree" },
      "icon": "link",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "2025-09",
      "source": "https://explorer.ooni.org/country/VN (linktr.ee с 09.2025; 05–11.2026: FPT AS18403 60/68 = 88.2%); https://www.reddit.com/r/VietNam/",
      "infraGroup": "fastly",
      "domains": [
        "linktr.ee",
        "api.linktr.ee",
        "assets.production.linktr.ee"
      ],
      "testEndpoints": [
        "https://linktr.ee/",
        "https://api.linktr.ee/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "2025-09",
          "source": "https://explorer.ooni.org/country/VN (FPT AS18403)"
        }
      },
      "notes": "Преимущественно FPT-специфичная блокировка (88.2% аномалий на AS18403; на VNPT в 11.2026 доступен напрямую). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "minds",
      "name_ru": "Minds",
      "name_en": "Minds",
      "name": { "ru": "Minds", "en": "Minds" },
      "icon": "users",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.minds.com 102/176 = 58.0%: FPT 90.8%, VNPT 91.7%); https://imap.sinarproject.org/; живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "cloudflare",
      "domains": [
        "minds.com",
        "www.minds.com",
        "cdn.minds.com"
      ],
      "testEndpoints": [
        "https://www.minds.com/",
        "https://cdn.minds.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (FPT/VNPT)"
        }
      },
      "notes": "Блокируется на FPT и VNPT (на Viettel открыт). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "vn-independent-blogs",
      "name_ru": "Заблокированные блоги WordPress / Blogspot",
      "name_en": "Blocked WordPress.com & Blogspot Blogs",
      "name": { "ru": "Заблокированные блоги WordPress / Blogspot", "en": "Blocked WordPress.com & Blogspot Blogs" },
      "icon": "file-text",
      "category": "social",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (anhbasam.wordpress.com 329/474 = 69.4%, doithoaionline.wordpress.com 339/487 = 69.6%, danlambaovn.blogspot.com 313/441 = 71.0%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "standalone",
      "domains": [
        "anhbasam.wordpress.com",
        "doithoaionline.wordpress.com",
        "exodusforvietnam.wordpress.com",
        "tiengnoidanchu.wordpress.com",
        "newosin.wordpress.com",
        "danlambaovn.blogspot.com",
        "bacaytruc.blogspot.com",
        "danoanviet.blogspot.com",
        "diendanctm.blogspot.com",
        "huynhngocchenh.blogspot.com",
        "lequocquan.blogspot.com"
      ],
      "testEndpoints": [
        "https://anhbasam.wordpress.com/",
        "https://danlambaovn.blogspot.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (поддомены блогов)"
        }
      },
      "notes": "Корневые wordpress.com и blogspot.com НЕ заблокированы (0% аномалий в OONI) — блокируются точечно конкретные вьетнамские общественно-политические блоги-поддомены по SNI на всех 3 ISP. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "disney-plus",
      "name_ru": "Disney+",
      "name_en": "Disney+",
      "name": { "ru": "Disney+", "en": "Disney+" },
      "icon": "film",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.disneyplus.com/ (живой тест VNPT AS45899 28.11.2026: редирект /welcome/unavailable — «Sorry, Disney+ is not available in your region»); https://sggp.org.vn/",
      "pinRank": 7,
      "infraGroup": "fastly",
      "domains": [
        "disneyplus.com",
        "www.disneyplus.com",
        "disney-plus.net",
        "bamgrid.com",
        "dssott.com",
        "cdn.registerdisney.go.com"
      ],
      "testEndpoints": [
        "https://www.disneyplus.com/",
        "https://www.disneyplus.com/welcome/unavailable"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.disneyplus.com/ (живой тест VN 28.11.2026)",
          "pinRank": 7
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
      "since": "2023-11",
      "source": "https://vnexpress.net/ (официальный уход Amazon Prime Video из Вьетнама 10–11.2023 из-за Указа 71); живой тест VNPT AS45899 28.11.2026: редирект /servicerestricted",
      "pinRank": 8,
      "infraGroup": "aws",
      "domains": [
        "primevideo.com",
        "www.primevideo.com",
        "atv-ps.amazon.com",
        "aiv-cdn.net",
        "aiv-delivery.net"
      ],
      "testEndpoints": [
        "https://www.primevideo.com/",
        "https://www.primevideo.com/servicerestricted"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "2023-11",
          "source": "https://vnexpress.net/ (11.2023); живой тест VN 28.11.2026",
          "pinRank": 8
        }
      }
    },
    {
      "id": "hulu",
      "name_ru": "Hulu",
      "name_en": "Hulu",
      "name": { "ru": "Hulu", "en": "Hulu" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.hulu.com/ (живой тест VNPT AS45899 28.11.2026: редирект на disneyplus.com/welcome/unavailable; сервис только для США)",
      "infraGroup": "fastly",
      "domains": [
        "hulu.com",
        "www.hulu.com",
        "huluim.com",
        "hulustream.com"
      ],
      "testEndpoints": [
        "https://www.hulu.com/",
        "https://auth.hulu.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.hulu.com/ (живой тест VN 28.11.2026)"
        }
      }
    },
    {
      "id": "paramount-plus",
      "name_ru": "Paramount+",
      "name_en": "Paramount+",
      "name": { "ru": "Paramount+", "en": "Paramount+" },
      "icon": "film",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.paramountplus.com/ (живой тест VNPT AS45899 28.11.2026: HTTP 406 Not Acceptable; сервис не запущен во Вьетнаме)",
      "infraGroup": "akamai",
      "domains": [
        "paramountplus.com",
        "www.paramountplus.com",
        "cbsivideo.com",
        "cbsaavideo.com"
      ],
      "testEndpoints": [
        "https://www.paramountplus.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.paramountplus.com/ (живой тест VN 28.11.2026)"
        }
      }
    },
    {
      "id": "peacock",
      "name_ru": "Peacock TV",
      "name_en": "Peacock TV",
      "name": { "ru": "Peacock TV", "en": "Peacock TV" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.peacocktv.com/ (живой тест VNPT AS45899 28.11.2026: редирект /unavailable — «unavailable in your region»)",
      "infraGroup": "fastly",
      "domains": [
        "peacocktv.com",
        "www.peacocktv.com",
        "nbcuni.com"
      ],
      "testEndpoints": [
        "https://www.peacocktv.com/",
        "https://www.peacocktv.com/unavailable"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.peacocktv.com/ (живой тест VN 28.11.2026)"
        }
      }
    },
    {
      "id": "espn-plus",
      "name_ru": "ESPN+",
      "name_en": "ESPN+",
      "name": { "ru": "ESPN+", "en": "ESPN+" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://plus.espn.com/ (живой тест VNPT AS45899 28.11.2026: HTTP 403 редирект на plus.espn.com/denied)",
      "infraGroup": "fastly",
      "domains": [
        "plus.espn.com",
        "espn.com",
        "espncdn.com",
        "watch.auth.api.espn.com"
      ],
      "testEndpoints": [
        "https://plus.espn.com/",
        "https://plus.espn.com/denied"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://plus.espn.com/ (живой тест VN 28.11.2026)"
        }
      }
    },
    {
      "id": "dazn",
      "name_ru": "DAZN",
      "name_en": "DAZN",
      "name": { "ru": "DAZN", "en": "DAZN" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.dazn.com/ (официально отсутствует локализованный спортивный сервис и права вещания во Вьетнаме)",
      "infraGroup": "fastly",
      "domains": [
        "dazn.com",
        "www.dazn.com",
        "dazn-api.com",
        "indazn.com"
      ],
      "testEndpoints": [
        "https://www.dazn.com/",
        "https://www.dazn.com/en-US/home"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.dazn.com/ (VN не поддерживается)"
        }
      }
    },
    {
      "id": "bbc-iplayer",
      "name_ru": "BBC iPlayer",
      "name_en": "BBC iPlayer",
      "name": { "ru": "BBC iPlayer", "en": "BBC iPlayer" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.bbc.co.uk/iplayer (строгий геоблок только для IP Великобритании + сам домен www.bbc.co.uk DPI-блокируется VNPT и FPT по OONI 2026)",
      "infraGroup": "fastly",
      "domains": [
        "bbc.co.uk",
        "www.bbc.co.uk",
        "vod-dash-uk-live.akamaized.net",
        "aod-dash-uk-live.akamaized.net"
      ],
      "testEndpoints": [
        "https://www.bbc.co.uk/iplayer",
        "https://www.bbc.co.uk/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.bbc.co.uk/iplayer (UK-only + DPI на VNPT/FPT)"
        }
      },
      "notes": "Даже после обхода DPI на bbc.co.uk видеопоток iPlayer требует IP Великобритании → vpnOnly: true."
    },
    {
      "id": "tubi",
      "name_ru": "Tubi TV",
      "name_en": "Tubi TV",
      "name": { "ru": "Tubi TV", "en": "Tubi TV" },
      "icon": "film",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://tubitv.com/ (живой тест VNPT AS45899 28.11.2026: редирект на gdpr.tubi.tv — «Unfortunately, we're not currently available in your area»)",
      "infraGroup": "aws",
      "domains": [
        "tubitv.com",
        "www.tubitv.com",
        "gdpr.tubi.tv",
        "uapi.adrise.tv"
      ],
      "testEndpoints": [
        "https://tubitv.com/",
        "https://gdpr.tubi.tv/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://tubitv.com/ (живой тест VN 28.11.2026)"
        }
      }
    },
    {
      "id": "pluto-tv",
      "name_ru": "Pluto TV",
      "name_en": "Pluto TV",
      "name": { "ru": "Pluto TV", "en": "Pluto TV" },
      "icon": "tv",
      "category": "video",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://pluto.tv/ (живой тест VNPT AS45899 28.11.2026: редирект на pluto.tv/intl/ — «Pluto TV is not available in your location»)",
      "infraGroup": "aws",
      "domains": [
        "pluto.tv",
        "www.pluto.tv",
        "service-stitcher.clusters.pluto.tv",
        "boot.pluto.tv"
      ],
      "testEndpoints": [
        "https://pluto.tv/",
        "https://pluto.tv/intl/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://pluto.tv/ (живой тест VN 28.11.2026)"
        }
      }
    },
    {
      "id": "dlive",
      "name_ru": "DLive",
      "name_en": "DLive",
      "name": { "ru": "DLive", "en": "DLive" },
      "icon": "video",
      "category": "video",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (dlive.tv 107/311 = 34.4%: Viettel 45.5%, VNPT 44.1%, FPT 28.9%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "aws",
      "domains": [
        "dlive.tv",
        "www.dlive.tv",
        "graphigo.prd.dlive.tv",
        "live.prd.dlive.tv"
      ],
      "testEndpoints": [
        "https://dlive.tv/",
        "https://graphigo.prd.dlive.tv/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (05–11.2026)"
        }
      },
      "notes": "Блокируется по SNI на всех трёх крупных проводных ISP Вьетнама. Размер ≥128 КБ: не проверено."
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
      "since": "не проверено",
      "source": "https://tidal.com/supported-countries (Вьетнам отсутствует в списке поддерживаемых стран; живой тест VNPT: HTTP 403)",
      "infraGroup": "fastly",
      "domains": [
        "tidal.com",
        "listen.tidal.com",
        "api.tidal.com",
        "auth.tidal.com"
      ],
      "testEndpoints": [
        "https://tidal.com/",
        "https://listen.tidal.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://tidal.com/supported-countries"
        }
      }
    },
    {
      "id": "qobuz",
      "name_ru": "Qobuz",
      "name_en": "Qobuz",
      "name": { "ru": "Qobuz", "en": "Qobuz" },
      "icon": "music",
      "category": "music",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.qobuz.com/ (живой тест VNPT AS45899 28.11.2026: HTTP 403 Access Denied на Akamai edgesuite.net); https://vnav.vn/",
      "infraGroup": "akamai",
      "domains": [
        "qobuz.com",
        "www.qobuz.com",
        "play.qobuz.com",
        "static.qobuz.com"
      ],
      "testEndpoints": [
        "https://www.qobuz.com/",
        "https://play.qobuz.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.qobuz.com/ (живой тест VN 28.11.2026)"
        }
      }
    },
    {
      "id": "pandora",
      "name_ru": "Pandora",
      "name_en": "Pandora",
      "name": { "ru": "Pandora", "en": "Pandora" },
      "icon": "radio",
      "category": "music",
      "block": "geo_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://www.pandora.com/ (живой тест VNPT AS45899 28.11.2026: редирект на pandora.com/restricted; сервис только для США)",
      "infraGroup": "standalone",
      "domains": [
        "pandora.com",
        "www.pandora.com",
        "mediaserver-cont-dc6-2-v4v6.pandora.com"
      ],
      "testEndpoints": [
        "https://www.pandora.com/",
        "https://www.pandora.com/restricted"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "geo_block",
          "since": "не проверено",
          "source": "https://www.pandora.com/ (живой тест VN 28.11.2026)"
        }
      }
    },
    {
      "id": "bbc",
      "name_ru": "BBC News / BBC Tiếng Việt",
      "name_en": "BBC News (Vietnamese)",
      "name": { "ru": "BBC News / BBC Tiếng Việt", "en": "BBC News (Vietnamese)" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.bbc.com 905/1270 = 71.3%: FPT 93.8%, VNPT 83.7%, Viettel 70.5%; www.bbc.co.uk FPT 88.6%, VNPT 77.8%); живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI)",
      "pinRank": 6,
      "infraGroup": "fastly",
      "domains": [
        "bbc.com",
        "www.bbc.com",
        "bbc.co.uk",
        "www.bbc.co.uk",
        "ichef.bbci.co.uk",
        "static.files.bbci.co.uk",
        "bbci.co.uk"
      ],
      "testEndpoints": [
        "https://www.bbc.com/vietnamese",
        "https://www.bbc.com/",
        "https://www.bbc.co.uk/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (ONI с 2000-х; OONI 2026)",
          "pinRank": 6
        }
      },
      "notes": "Многолетняя двойная блокировка DNS NXDOMAIN + TLS SNI DPI на всех трёх проводных ISP. Точный месяц первичного введения в 2000-х: не проверено. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "rfa",
      "name_ru": "Radio Free Asia (RFA Tiếng Việt)",
      "name_en": "Radio Free Asia (RFA)",
      "name": { "ru": "Radio Free Asia (RFA Tiếng Việt)", "en": "Radio Free Asia (RFA)" },
      "icon": "radio",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.rfa.org 397/799 = 49.7%: Viettel 71.6%, VNPT 48.4%, FPT 37.3%, ViettelMob 100%); живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI)",
      "pinRank": 11,
      "infraGroup": "akamai",
      "domains": [
        "rfa.org",
        "www.rfa.org",
        "rfagroup.org"
      ],
      "testEndpoints": [
        "https://www.rfa.org/vietnamese/",
        "https://www.rfa.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (ONI с 2000-х; OONI 2026)",
          "pinRank": 11
        }
      },
      "notes": "Двойная блокировка DNS NXDOMAIN + TLS SNI DPI по всем 3 ISP. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "voa",
      "name_ru": "Voice of America (VOA Tiếng Việt)",
      "name_en": "Voice of America (VOA)",
      "name": { "ru": "Voice of America (VOA Tiếng Việt)", "en": "Voice of America (VOA)" },
      "icon": "radio",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.voatiengviet.com 175/347 = 50.4%: VNPT 74.6%, Viettel 61.8%, FPT 43.9%; www.voanews.com VNPT 65.5%, FPT 41.3%); живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI)",
      "pinRank": 12,
      "infraGroup": "akamai",
      "domains": [
        "voatiengviet.com",
        "www.voatiengviet.com",
        "voanews.com",
        "www.voanews.com",
        "gdb.voanews.com"
      ],
      "testEndpoints": [
        "https://www.voatiengviet.com/",
        "https://www.voanews.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (ONI с 2000-х; OONI 2026)",
          "pinRank": 12
        }
      },
      "notes": "Двойная блокировка DNS NXDOMAIN + TLS SNI DPI. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "rfi",
      "name_ru": "RFI Tiếng Việt (Radio France Internationale)",
      "name_en": "RFI Vietnamese",
      "name": { "ru": "RFI Tiếng Việt (Radio France Internationale)", "en": "RFI Vietnamese" },
      "icon": "radio",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.rfi.fr 304/467 = 65.1%: FPT 83.0%, Viettel 79.6%, VNPT 44.6%; vi.rfi.fr 179/389 = 46.0%); живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI)",
      "pinRank": 13,
      "infraGroup": "akamai",
      "domains": [
        "rfi.fr",
        "www.rfi.fr",
        "vi.rfi.fr",
        "s.rfi.fr"
      ],
      "testEndpoints": [
        "https://www.rfi.fr/vi/",
        "https://vi.rfi.fr/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)",
          "pinRank": 13
        }
      },
      "notes": "Двойная блокировка DNS NXDOMAIN + TLS SNI DPI по всем 3 ISP. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "luatkhoa",
      "name_ru": "Luật Khoa Tạp chí",
      "name_en": "Luat Khoa Magazine",
      "name": { "ru": "Luật Khoa Tạp chí", "en": "Luat Khoa Magazine" },
      "icon": "scale",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.luatkhoa.com 230/369 = 62.3%: FPT 99.0%, VNPT 87.0%, Viettel 46.7%); https://imap.sinarproject.org/; живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI)",
      "pinRank": 14,
      "infraGroup": "cloudflare",
      "domains": [
        "luatkhoa.com",
        "www.luatkhoa.com",
        "luatkhoa.org",
        "www.luatkhoa.org"
      ],
      "testEndpoints": [
        "https://www.luatkhoa.com/",
        "https://luatkhoa.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (iMAP / OONI 2026)",
          "pinRank": 14
        }
      },
      "notes": "Двойная блокировка DNS NXDOMAIN + TLS SNI DPI на обоих доменах (.com и .org). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "the-vietnamese",
      "name_ru": "The Vietnamese Magazine",
      "name_en": "The Vietnamese Magazine",
      "name": { "ru": "The Vietnamese Magazine", "en": "The Vietnamese Magazine" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.thevietnamese.org 132/353 = 37.4%: VNPT 76.8%, FPT 33.7%, Viettel 32.6%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "standalone",
      "domains": [
        "thevietnamese.org",
        "www.thevietnamese.org"
      ],
      "testEndpoints": [
        "https://www.thevietnamese.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Независимое англоязычное издание о правах человека и политике Вьетнама. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "the88project",
      "name_ru": "The 88 Project",
      "name_en": "The 88 Project",
      "name": { "ru": "The 88 Project", "en": "The 88 Project" },
      "icon": "shield",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (the88project.org 297/425 = 69.9%: FPT 92.9%, Viettel 84.2%, VNPT 72.2%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "cloudflare",
      "domains": [
        "the88project.org",
        "www.the88project.org"
      ],
      "testEndpoints": [
        "https://the88project.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Правозащитный мониторинг и база данных по свободе слова во Вьетнаме. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "amnesty",
      "name_ru": "Amnesty International",
      "name_en": "Amnesty International",
      "name": { "ru": "Amnesty International", "en": "Amnesty International" },
      "icon": "shield",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.amnesty.org 338/809 = 41.8%: FPT 88.7%, VNPT 83.2%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "cloudflare",
      "domains": [
        "amnesty.org",
        "www.amnesty.org"
      ],
      "testEndpoints": [
        "https://www.amnesty.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (FPT/VNPT)"
        }
      },
      "notes": "Стабильный SNI-блок на FPT и VNPT (на Viettel в 2026 открывается напрямую). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "freedom-house",
      "name_ru": "Freedom House",
      "name_en": "Freedom House",
      "name": { "ru": "Freedom House", "en": "Freedom House" },
      "icon": "globe",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (freedomhouse.org 148/457 = 32.4%: Viettel AS7552 145/199 = 72.9%, ViettelMob AS24086 11/11 = 100%)",
      "infraGroup": "standalone",
      "domains": [
        "freedomhouse.org",
        "www.freedomhouse.org"
      ],
      "testEndpoints": [
        "https://freedomhouse.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (Viettel AS7552/AS24086)"
        }
      },
      "notes": "Viettel-специфичная блокировка (на VNPT и FPT открывается напрямую). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "thoibao",
      "name_ru": "Thời Báo (thoibao.de)",
      "name_en": "Thoi Bao (thoibao.de)",
      "name": { "ru": "Thời Báo (thoibao.de)", "en": "Thoi Bao (thoibao.de)" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (thoibao.com 273/431 = 63.3%: FPT 93.0%, VNPT 79.5%, Viettel 61.1%); живой тест VNPT AS45899 28.11.2026 (thoibao.de DNS NXDOMAIN + DPI SNI; thoibao.com DPI SNI)",
      "infraGroup": "cloudflare",
      "domains": [
        "thoibao.de",
        "www.thoibao.de",
        "thoibao.com",
        "www.thoibao.com"
      ],
      "testEndpoints": [
        "https://thoibao.de/",
        "https://thoibao.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Независимое вьетнамское издание (Берлин). Двойной DNS+SNI на VNPT. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "vietnam-thoibao",
      "name_ru": "Việt Nam Thời Báo (VNTB)",
      "name_en": "Vietnam Thoi Bao (VNTB)",
      "name": { "ru": "Việt Nam Thời Báo (VNTB)", "en": "Vietnam Thoi Bao (VNTB)" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (vietnamthoibao.org 260/399 = 65.2%: FPT 95.1%, VNPT 79.7%, Viettel 63.7%); живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI)",
      "infraGroup": "standalone",
      "domains": [
        "vietnamthoibao.org",
        "www.vietnamthoibao.org"
      ],
      "testEndpoints": [
        "https://vietnamthoibao.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Независимая ассоциация журналистов IJAVN; двойной DNS+SNI на VNPT и блок на всех 3 ISP. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "sbtn",
      "name_ru": "SBTN",
      "name_en": "SBTN (Saigon Broadcasting TV)",
      "name": { "ru": "SBTN", "en": "SBTN (Saigon Broadcasting TV)" },
      "icon": "tv",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.sbtn.tv 236/356 = 66.3%: FPT 91.8%, VNPT 73.5%, Viettel 66.9%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "standalone",
      "domains": [
        "sbtn.tv",
        "www.sbtn.tv"
      ],
      "testEndpoints": [
        "https://www.sbtn.tv/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Крупный телеканал и новостной портал вьетнамской диаспоры (США). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "nguoi-viet",
      "name_ru": "Người Việt Daily News",
      "name_en": "Nguoi Viet Daily News",
      "name": { "ru": "Người Việt Daily News", "en": "Nguoi Viet Daily News" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.nguoi-viet.com 283/428 = 66.1%: FPT 92.9%, VNPT 81.3%, Viettel 65.8%); живой тест VNPT AS45899 28.11.2026 (DNS NXDOMAIN + DPI SNI)",
      "infraGroup": "cloudflare",
      "domains": [
        "nguoi-viet.com",
        "www.nguoi-viet.com"
      ],
      "testEndpoints": [
        "https://www.nguoi-viet.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Старейшая ежедневная газета вьетнамской диаспоры в США; двойной DNS+SNI. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "vietbao",
      "name_ru": "Việt Báo",
      "name_en": "Viet Bao",
      "name": { "ru": "Việt Báo", "en": "Viet Bao" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (vietbao.com 280/429 = 65.3%: FPT 93.5%, VNPT 84.7%, Viettel 63.6%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "cloudflare",
      "domains": [
        "vietbao.com",
        "www.vietbao.com"
      ],
      "testEndpoints": [
        "https://vietbao.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Размер ≥128 КБ: не проверено."
    },
    {
      "id": "baotiengdan",
      "name_ru": "Báo Tiếng Dân",
      "name_en": "Bao Tieng Dan",
      "name": { "ru": "Báo Tiếng Dân", "en": "Bao Tieng Dan" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (baotiengdan.com 314/447 = 70.2%: FPT 91.3%, Viettel 74.7%, VNPT 71.4%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "standalone",
      "domains": [
        "baotiengdan.com",
        "www.baotiengdan.com"
      ],
      "testEndpoints": [
        "https://baotiengdan.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Размер ≥128 КБ: не проверено."
    },
    {
      "id": "danchimviet",
      "name_ru": "Đàn Chim Việt",
      "name_en": "Dan Chim Viet",
      "name": { "ru": "Đàn Chim Việt", "en": "Dan Chim Viet" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.danchimviet.info 278/429 = 64.8%: FPT 87.4%, VNPT 78.9%, Viettel 68.9%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "cloudflare",
      "domains": [
        "danchimviet.info",
        "www.danchimviet.info"
      ],
      "testEndpoints": [
        "https://www.danchimviet.info/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Размер ≥128 КБ: не проверено."
    },
    {
      "id": "bpsos",
      "name_ru": "BPSOS (Boat People SOS)",
      "name_en": "BPSOS (Boat People SOS)",
      "name": { "ru": "BPSOS (Boat People SOS)", "en": "BPSOS (Boat People SOS)" },
      "icon": "shield",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.bpsos.org 199/414 = 48.1%: FPT 91.2%, VNPT 85.9%, Viettel 21.2%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "cloudflare",
      "domains": [
        "bpsos.org",
        "www.bpsos.org"
      ],
      "testEndpoints": [
        "https://www.bpsos.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Правозащитная и гуманитарная НКО (США). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "vnhrnet",
      "name_ru": "Vietnam Human Rights Network / Defend the Defenders",
      "name_en": "Vietnam Human Rights Network / Defend the Defenders",
      "name": { "ru": "Vietnam Human Rights Network / Defend the Defenders", "en": "Vietnam Human Rights Network / Defend the Defenders" },
      "icon": "shield",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (vnhrnet.org 225/385 = 58.4%, vietnamhumanrights.net 144/345 = 41.7%, vietnamhumanrightsdefenders.net 126/343 = 36.7%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "cloudflare",
      "domains": [
        "vnhrnet.org",
        "www.vnhrnet.org",
        "vietnamhumanrights.net",
        "www.vietnamhumanrights.net",
        "vietnamhumanrightsdefenders.net",
        "www.vietnamhumanrightsdefenders.net"
      ],
      "testEndpoints": [
        "https://vnhrnet.org/",
        "https://www.vietnamhumanrightsdefenders.net/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI 2026)"
        }
      },
      "notes": "Размер ≥128 КБ: не проверено."
    },
    {
      "id": "haaretz",
      "name_ru": "Haaretz",
      "name_en": "Haaretz",
      "name": { "ru": "Haaretz", "en": "Haaretz" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (www.haaretz.com 157/417 = 37.6%, 2 confirmed: FPT 92.2%, VNPT 64.9%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "fastly",
      "domains": [
        "haaretz.com",
        "www.haaretz.com"
      ],
      "testEndpoints": [
        "https://www.haaretz.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (FPT/VNPT)"
        }
      },
      "notes": "Блокируется по SNI на FPT и VNPT (на Viettel открыт). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "taz-de",
      "name_ru": "Die Tageszeitung (taz.de)",
      "name_en": "Die Tageszeitung (taz.de)",
      "name": { "ru": "Die Tageszeitung (taz.de)", "en": "Die Tageszeitung (taz.de)" },
      "icon": "newspaper",
      "category": "news",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (taz.de 150/373 = 40.2%: FPT 95.0%, VNPT 72.2%); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "infraGroup": "standalone",
      "domains": [
        "taz.de",
        "www.taz.de"
      ],
      "testEndpoints": [
        "https://taz.de/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (FPT/VNPT)"
        }
      },
      "notes": "Немецкая ежедневная газета; стабильный SNI-блок на FPT и VNPT (на Viettel открыт). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "pastebin",
      "name_ru": "Pastebin",
      "name_en": "Pastebin",
      "name": { "ru": "Pastebin", "en": "Pastebin" },
      "icon": "code-2",
      "category": "dev",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (pastebin.com 209/312 = 67.0%: FPT 93.8%, VNPT 83.3%, Viettel 60.5%; активен в 2024–2026); живой тест VNPT AS45899 28.11.2026 (DPI SNI)",
      "pinRank": 15,
      "infraGroup": "cloudflare",
      "domains": [
        "pastebin.com",
        "www.pastebin.com"
      ],
      "testEndpoints": [
        "https://pastebin.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (2024–2026)",
          "pinRank": 15
        }
      },
      "notes": "Стабильная SNI-блокировка по всем 3 проводным ISP Вьетнама. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "ipfs-gateway",
      "name_ru": "IPFS Public Gateway (ipfs.io)",
      "name_en": "IPFS Public Gateway (ipfs.io)",
      "name": { "ru": "IPFS Public Gateway (ipfs.io)", "en": "IPFS Public Gateway (ipfs.io)" },
      "icon": "network",
      "category": "dev",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (ipfs.io: Viettel AS7552 103/130 = 79.2%; VNPT 3/75, FPT 1/92)",
      "infraGroup": "cloudflare",
      "domains": [
        "ipfs.io",
        "dweb.link",
        "docs.ipfs.tech"
      ],
      "testEndpoints": [
        "https://ipfs.io/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (Viettel AS7552)"
        }
      },
      "notes": "Viettel-специфичная блокировка публичного шлюза ipfs.io (на VNPT и FPT открывается напрямую). Размер ≥128 КБ: не проверено."
    },
    {
      "id": "google-groups",
      "name_ru": "Google Groups",
      "name_en": "Google Groups",
      "name": { "ru": "Google Groups", "en": "Google Groups" },
      "icon": "users",
      "category": "work",
      "block": "dpi_sni",
      "vpnOnly": false,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (groups.google.com: FPT AS18403 1327/1397 = 95.0%, blocking=dns и http-failure; VNPT 11/2122, Viettel 6/1306)",
      "infraGroup": "google",
      "domains": [
        "groups.google.com"
      ],
      "testEndpoints": [
        "https://groups.google.com/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "dpi_sni",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (FPT AS18403)"
        }
      },
      "notes": "FPT-специфичная двойная блокировка (DNS + HTTP/SNI) при полной доступности остальных сервисов Google и при открытости groups.google.com на VNPT/Viettel. Размер ≥128 КБ: не проверено."
    },
    {
      "id": "tor-project",
      "name_ru": "Сеть Tor (подключение / мосты)",
      "name_en": "Tor Network (Bootstrap / Bridges)",
      "name": { "ru": "Сеть Tor (подключение / мосты)", "en": "Tor Network (Bootstrap / Bridges)" },
      "icon": "shield",
      "category": "other",
      "block": "ip_block",
      "vpnOnly": true,
      "since": "не проверено",
      "source": "https://explorer.ooni.org/country/VN (OONI test_name=tor 05–11.2026: VNPT AS45899 2967/2999 = 98.9%, AS149078 76/194 = 39.2%, FPT 227/2171 = 10.5%, Viettel 281/3457 = 8.1%; torsf 44/70 = 62.9%)",
      "infraGroup": "standalone",
      "domains": [
        "torproject.org",
        "www.torproject.org",
        "bridges.torproject.org",
        "tb-manual.torproject.org"
      ],
      "testEndpoints": [
        "https://www.torproject.org/",
        "https://bridges.torproject.org/"
      ],
      "protocols": ["tls"],
      "regions": {
        "VN": {
          "block": "ip_block",
          "since": "не проверено",
          "source": "https://explorer.ooni.org/country/VN (OONI tor bootstrap VNPT 98.9%)"
        }
      },
      "notes": "Важное отличие от РФ: сам веб-сайт torproject.org во Вьетнаме открывается (1.6% аномалий), но прямое подключение (bootstrap) к директориям и входным узлам сети Tor на VNPT AS45899 режется на 98.9% → требуются мосты obfs4/WebTunnel либо VPN."
    }
  ]
}
```
