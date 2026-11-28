# Исследование VPN-ядра (`sing-box`), TUN/WinDivert, форматов ссылок/подписок и лицензий для Reopen

**Дата исследования:** 2026-11-28  
**Область:** Раздел 7 и Раздел 13 `REOPEN_SPEC.md`  
**Целевая платформа:** Windows 10 1809+ / Windows 11 (x64)

> **Примечание о достоверности:** Все версии, хэши, JSON-схемы, регулярные выражения и лицензии сверены с официальными репозиториями, релизами GitHub и документацией проектов (`SagerNet/sing-box`, `SagerNet/sing-tun`, `SagerNet/sing-geosite`, `SagerNet/sing-geoip`, `bol-van/zapret2`, `basil00/WinDivert`, `wintun.net`, `Gozargah/Marzban`, `docs.rw`, `hysteria.network`, `shadowsocks.org`, `tauri-apps/tauri`, `facebook/react`, `lucide-icons/lucide`, `rsms/inter`, `JetBrains/JetBrainsMono`). Эмпирические пункты, требующие живого прогона на целевой машине с правами администратора, явно помечены как **«не проверено»**.

---

## 1. Последний стабильный релиз `sing-box` и изменения схемы (1.10 → 1.14)

### 1.1 Актуальный стабильный релиз и структура бинарника

По данным GitHub Releases `SagerNet/sing-box` (`https://api.github.com/repos/SagerNet/sing-box/releases/latest`):

- **Последний стабильный релиз:** **`v1.14.6`** (`prerelease: false`)
- **Дата публикации:** **`2026-11-28T00:57:36Z`**
- **Хронология мажорных веток:**
  - `v1.11.0` — ~2025-02-01
  - `v1.12.0` — ~2025-08-07
  - `v1.13.0` — ~2026-02-28 (последний патч ветки: `v1.13.21` от `2026-08-30`)
  - `v1.14.0` — `2026-08-31` → `v1.14.1` (`2026-09-15`) → `v1.14.2` (`2026-09-24`) → `v1.14.3` (`2026-10-09`) → `v1.14.4` (`2026-10-24`) → `v1.14.5` (`2026-11-27`) → **`v1.14.6` (`2026-11-28`)**
  - *(ветка `1.15.x` находится в pre-release/testing; для продакшена фиксируем стабильную `v1.14.6`)*

- **Шаблон URL для Windows x64:**
  ```text
  https://github.com/SagerNet/sing-box/releases/download/v{VERSION}/sing-box-{VERSION}-windows-amd64.zip
  ```
- **Артефакт `v1.14.6`:**
  - URL: `https://github.com/SagerNet/sing-box/releases/download/v1.14.6/sing-box-1.14.6-windows-amd64.zip`
  - Размер: `33 179 971` байт (~31,64 МиБ)
  - SHA-256 (из GitHub Releases API `digest`): `c298c9c295d320ac838aa284a36121cd6f1450feb6768b56fa4ed59f0d24517b`
  - *(Также публикуется `sing-box-1.14.6-windows-amd64-legacy-windows-7.zip`, он не нужен, т.к. Reopen поддерживает Windows 10 1809+ x64).*

- **Структура ZIP-архива** (проверено по `.github/workflows/build.yml` тега `v1.14.6`):
  ```text
  sing-box-1.14.6-windows-amd64/
  ├── LICENSE
  └── sing-box.exe
  ```
  `wintun.dll` в ZIP-архиве **отсутствует**, потому что она **вшита внутрь `sing-box.exe`** (подробнее в разделе 2.1).

- **Теги сборки официального Windows-бинарника** (`release/DEFAULT_BUILD_TAGS_OTHERS` тега `v1.14.6`):
  ```text
  with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_acme,with_clash_api,with_tailscale,with_ccm,with_ocm,with_cloudflared,with_usbip,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0
  ```
  Это гарантирует наличие в официальном `sing-box.exe`: TUN-стеков `system`/`gvisor`/`mixed`, QUIC (Hysteria2, TUIC, DoH3/DoQ), WireGuard (`endpoints`), uTLS (для Reality), Clash API и нативного sing-box API (`services[].type == "api"`).

### 1.2 Критические ломающие изменения схемы (`1.10` → `1.14` + прогноз `1.15`)

Проверено по `docs/migration.md`, `docs/deprecated.md`, `docs/configuration/**` и исходному коду тега `v1.14.6`:

| Область | Устаревший синтаксис (НЕ ИСПОЛЬЗОВАТЬ) | Когда устарело / удалено | Актуальный синтаксис в `sing-box v1.14.6` |
|---|---|---|---|
| **GeoIP / Geosite** | `route.geoip`, `route.geosite`, поля `geoip`/`geosite`/`source_geoip` в правилах | Устарело в `1.8.0`, **удалено в `1.12.0`** | `route.rule_set` (`.srs` binary / `.json` source / `inline`) + `ip_is_private: true` для частных сетей + `experimental.cache_file.enabled: true` для кэширования |
| **TUN адреса и маршруты** | `inet4_address`, `inet6_address`, `inet4_route_address`, `inet6_route_address`, `inet4_route_exclude_address`, `inet6_route_exclude_address` | Устарело в `1.10.0`, **удалено в `1.12.0`** | Объединённые массивы `address`, `route_address`, `route_exclude_address` |
| **Специальные outbound и поля inbound** | Outbound `type: "block"`, `type: "dns"`; поля `inbound.sniff`, `inbound.sniff_timeout`, `inbound.domain_strategy`; `direct.override_address` / `override_port`; `tun.gso` | Устарело в `1.11.0`, **удалено в `1.13.0`** | Правила маршрутизации с `action`: `"sniff"`, `"hijack-dns"`, `"reject"`, `"resolve"`, `"route-options"` |
| **WireGuard** | `outbounds[].type == "wireguard"` | Устарело в `1.11.0`, **удалено в `1.13.0`** | Только верхнеуровневый блок **`endpoints[]`** (`type: "wireguard"`) |
| **DNS-серверы** | Строковый формат `"address": "https://1.1.1.1/dns-query"`, `"address": "local"`, `"address": "fakeip"`, `"address_resolver"`, `"address_strategy"`, отдельный блок `dns.fakeip` | Устарело в `1.12.0`, **удалено в `1.14.0`** | Типизированные объекты `dns.servers[]`: `"type": "https"|"tls"|"udp"|"tcp"|"local"|"fakeip"|...`, поле `"server"` вместо `"address"`, `"domain_resolver"` (если `server` — домен) |
| **DNS-правило `outbound` и `dial.domain_strategy`** | `dns.rules[].outbound: "any"`, `outbounds[].domain_strategy` | Устарело в `1.12.0`, **удалено в `1.14.0`** | **`route.default_domain_resolver`** (строка тега или объект `{ "server": "..." }`) и/или `domain_resolver` на конкретном outbound |
| **Загрузка удалённых rule-set** | `rule_set[].download_detour`, неявный дефолтный HTTP-клиент | Устарело в **`1.14.0`** (удаление в `1.16.0`) | Верхнеуровневый массив **`http_clients[]`** + `route.default_http_client` и/или `rule_set[].http_client` (тег или inline-объект). Также в `1.14.0` добавлен `rule_set[].initial_path` (офлайн-фоллбэк до скачивания) |
| **DNS кэш и фильтры ответов** | `dns.independent_cache`, `experimental.cache_file.store_rdrc`, `dns.rules[].strategy`, `dns.rules[]` с `ip_cidr`/`ip_is_private`/`geoip-*` без `match_response`, `rule_set_ip_cidr_accept_empty` | Устарело в **`1.14.0`** (удаление в `1.16.0`) | Удалить `independent_cache`; использовать `cache_file.store_dns: true`; для фильтрации DNS по IP-ответу использовать `action: "evaluate"` + `match_response: true` + `action: "respond"` |
| **TUN DNS** | Только `route.rules` без явного `dns_mode` | Новое в **`1.14.0`** | `tun.dns_mode`: `"hijack"` (по умолчанию при `auto_route: true`), `"native"`, `"disabled"`; опционально `tun.dns_address` |
| **TUN `stack`** | `"stack": "mixed"` / `"system"` / `"gvisor"` | Работает в `1.14.6`; в `1.15.0` планируется deprecation (удаление в `1.17.0`) | В `1.14.6` можно не указывать (по умолчанию `mixed` при сборке с `with_gvisor`) или явно задать `"mixed"` — и убрать при будущем обновлении на `1.15+` |

### 1.3 Критическая ловушка `v1.12+` / `v1.14.6`: `"detour": "direct"` запрещён!

Проверено по исходному коду `common/dialer/detour.go` тега `v1.14.6`:
```go
if !d.defaultOutbound && !d.disableEmptyDirectCheck {
    if directDialer, isDirect := dialer.(DirectDialer); isDirect {
        if directDialer.IsEmpty() {
            d.initErr = E.New("detour to an empty direct outbound makes no sense")
            return
        }
    }
}
```
**Последствие для генератора конфигов Reopen:**
- В новых типизированных `dns.servers[]` (например, `type: "https"`) и в `http_clients[]` отсутствие поля `detour` означает **прямое подключение** (в отличие от старого DNS до 1.12, который по умолчанию шёл через первый outbound!).
- Если явно указать `"detour": "direct"` при пустом `{ "type": "direct", "tag": "direct" }`, `sing-box v1.14.6` **завершится с фатальной ошибкой валидации**: `detour to an empty direct outbound makes no sense`.
- **Правило:** для прямого DoH (`dns-direct`) и прямого `http_client` поле `detour` **не указывать**; для проксируемого DoH (`dns-proxy`) и проксируемого `http_client` явно задавать `"detour": "proxy"`.

### 1.4 Официальные `.srs` rule-sets для РФ и Вьетнама

Проверено через GitHub Git Trees API веток `rule-set` (`SagerNet/sing-geosite`, `SagerNet/sing-geoip`) и `release` (`runetfreedom/russia-v2ray-rules-dat`):

| Назначение | Репозиторий | Проверенные файлы `.srs` | URL (GitHub raw) |
|---|---|---|---|
| Российские домены (категория RU) | `SagerNet/sing-geosite` | `geosite-category-ru.srs`, `geosite-tld-ru.srs`, `geosite-category-gov-ru.srs`, `geosite-category-bank-ru.srs`, `geosite-yandex.srs`, `geosite-vk.srs`, `geosite-mailru.srs` | `https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs` и `.../geosite-tld-ru.srs` |
| Российские IP (GeoIP RU) | `SagerNet/sing-geoip` | `geoip-ru.srs` | `https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs` |
| Вьетнамские IP (при необходимости) | `SagerNet/sing-geoip` | `geoip-vn.srs` | `https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-vn.srs` |
| Расширенный RU-набор (опциональное зеркало/альтернатива) | `runetfreedom/russia-v2ray-rules-dat` | `sing-box/rule-set-geosite/geosite-ru.srs`, `geosite-category-ru.srs`, `sing-box/rule-set-geoip/geoip-ru.srs` | `https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geosite/geosite-category-ru.srs` |

**Рекомендация для Reopen (устойчивость к блокировкам, п. 12 ТЗ):**
- Поставлять в дистрибутиве предскачанные `.srs` файлы (`geosite-category-ru.srs`, `geosite-tld-ru.srs`, `geoip-ru.srs`) с проверкой SHA-256 и указывать их в **`initial_path`** (новая опция `sing-box 1.14.0`!), а `url` — с загрузкой через `http_client: "http-proxy"` (через VPN-прокси) или зеркала Reopen. Тогда `sing-box` гарантированно стартует мгновенно даже при заблокированном `raw.githubusercontent.com` и без предварительного кэша.
- *Важно:* `geosite-category-ru.srs` покрывает крупные RU-сервисы и банки, а `geosite-tld-ru.srs` (плюс `.ru`, `.рф` / `.xn--p1ai`, `.su`) гарантирует, что локальные российские домены (Госуслуги, региональные банки) не уйдут в VPN.
- *Важно для `dns.rules`:* В правилах DNS (`dns.rules`) ссылаться **только на доменные rule-sets** (`geosite-category-ru`, `geosite-tld-ru`), но **НЕ** на `geoip-ru` без `evaluate`/`match_response` — в `sing-box 1.14.0+` ссылка на чисто IP-шный rule-set в обычном DNS-правиле устарела и может отклоняться при старте.

---

## 2. Windows TUN (`wintun`) и совместная работа с WinDivert (`winws2`)

### 2.1 Как `sing-box` создаёт TUN на Windows (`wintun`)

Проверено по исходному коду `SagerNet/sing-tun` (коммит `adc31e26d330`, закреплённый в `go.mod` `sing-box v1.14.6`):

1. **Встроенный `wintun.dll` (не нужно скачивать отдельно!):**
   - `sing-tun/internal/wintun/dll_windows_amd64.go` содержит `//go:embed amd64/wintun.dll` (версия Wintun **`0.14.1`**, указано в `internal/wintun/README.md`).
   - При старте TUN-inbound `sing-tun/internal/wintun/dll_windows.go` загружает библиотеку напрямую в память через `memmod.LoadLibrary(dllContent)` без необходимости хранить отдельный `wintun.dll` рядом с `sing-box.exe`.
   - При создании адаптера вызывается `wintun.CreateAdapter(options.Name, TunnelType, generateGUIDByDeviceName(options.Name))`, где GUID детерминированно вычисляется из `MD5("wintun" + interface_name)` — это позволяет `ReopenService` предсказуемо находить адаптер по имени (например, `"ReopenTun"`).
   - Требуются права Administrator / LocalSystem — они уже есть у службы `ReopenService`.

2. **Сравнение сетевых стеков (`tun.stack`) на Windows (`v1.14.6`):**

| Стек | Как работает | Плюсы на Windows | Минусы / риски |
|---|---|---|---|
| **`mixed`** *(по умолчанию в официальной сборке с `with_gvisor`)* | TCP через системный стек ОС (`system`), UDP через userspace-стек `gVisor` | Лучший баланс: высокая пропускная способность TCP (почти нативная) + корректный UDP/QUIC/STUN/Full-Cone NAT без ограничений Windows UDP | Чуть выше потребление RAM/CPU на тяжёлом UDP, чем у чистого `system` |
| **`system`** | TCP и UDP через стек ядра Windows | Минимальные CPU и RAM | Исторически хуже совместимость со сложным UDP NAT / некоторыми файрволами Windows |
| **`gvisor`** | Полностью userspace TCP/IP стек Google gVisor | Максимальная изоляция от стека ОС | Выше нагрузка на CPU и ниже пиковая скорость TCP-загрузок |

**Выбор для Reopen:** использовать **`mixed`** (значение по умолчанию в `v1.14.6`; в конфиге можно оставить `"stack": "mixed"` с пометкой убрать при переходе на `1.15+`, когда появится нативный стек `sing-tun` и `stack` станет deprecated).

3. **Параметры `auto_route`, `strict_route`, `dns_mode` и `auto_detect_interface`:**
   - `"auto_route": true` — автоматически добавляет маршруты по умолчанию в таблицу маршрутизации Windows (через WinIPCfg), направляя трафик в адаптер `ReopenTun`.
   - `"route": { "auto_detect_interface": true }` — **обязательно** при `auto_route: true`: привязывает исходящие сокеты `sing-box` (и прямые, и до VPN-сервера) к реальному физическому интерфейсу по умолчанию, предотвращая петлю маршрутизации (routing loop).
   - `"strict_route": true` — на Windows:
     - делает неподдерживаемые маршруты недостижимыми;
     - предотвращает **утечку DNS из-за Windows Smart Multi-Homed Name Resolution** (когда Windows параллельно шлёт DNS-запросы на все сетевые адаптеры, включая физический NIC с DNS провайдера);
     - в `sing-box 1.14.0+` в паре с `"dns_mode": "hijack"` (значение по умолчанию при `auto_route: true`) **блокирует трафик на порт 53 через любые интерфейсы, кроме TUN** (проверено в `docs/configuration/inbound/tun.md`).
     - *Ограничение из официальной документации:* `strict_route: true` в отдельных случаях может мешать работе виртуальных машин (VirtualBox / VMware bridge). При необходимости можно заложить диагностическую заметку.
   - `"dns_mode": "hijack"` (новое в `1.14.0`): назначает per-interface DNS на Wintun-адаптер (если `dns_address` не указан — автоматически берётся следующий IP после `address`, т.е. для `172.19.0.1/30` это `172.19.0.2`, для `fdfe:dcba:9876::1/126` — `fdfe:dcba:9876::2`) и обрабатывает запросы к нему как `hijack-dns`. Дополнительно в `route.rules` обязательно держим `{ "action": "sniff" }` + `{ "protocol": "dns", "action": "hijack-dns" }`, чтобы перехватывать и приложения, которые обращаются напрямую к сторонним DNS по 53 порту (например, `8.8.8.8:53`).
   - `"route_exclude_address"` — исключает локальные/частные подсети (или IP VPN-сервера) из таблицы маршрутизации TUN, если требуется прямой доступ к LAN без прохождения через Wintun (особенно полезно для принтеров/SMB и снижения нагрузки; но *не* исключать публичные DNS-серверы, если нужно их перехватывать).

### 2.2 Совместная работа `winws2` (WinDivert) и `sing-box` (wintun) без конфликтов

**Почему возникает конфликт при наивном запуске:**
1. **Перехват трафика на виртуальном интерфейсе Wintun:** WinDivert работает на уровне WFP (Windows Filtering Platform) и по умолчанию перехватывает пакеты на **всех** сетевых интерфейсах, соответствующих фильтру (`--wf-tcp-out=80,443`, `--wf-udp-out=443` и т.д.). Когда трафик приложения идёт в TUN (`ReopenTun`), пакет проходит WFP **дважды**: сначала как исходный пакет в интерфейс `ReopenTun` (с `ifIdx = <wintun_ifIdx>`), а затем — уже после проксирования/прямого выхода `sing-box` — как исходящий пакет на физическом адаптере (с `ifIdx = <physical_ifIdx>`).
   - Если `winws2` начнёт применять DPI-десинхронизацию (split/disorder/fake) на интерфейсе `ReopenTun`, он сломает передачу пакетов в userspace-стек `sing-box` (gVisor/system TUN), вызовет потерю пакетов или двойную фрагментацию.
2. **Порча зашифрованного туннеля до VPN-сервера:** VLESS+Reality, Trojan, Hysteria2, TUIC часто работают на стандартных портах `TCP 443` и `UDP 443`. Если в `winws2` есть профиль без `--hostlist` (или SNI VPN-сервера/Reality маскировочный домен случайно совпал с доменом из `--hostlist`), `winws2` применит `fake`/`multisplit` к самому VPN-соединению и оборвёт туннель.
3. **Гонка управления DNS:** если при включённом VPN активен адаптерный режим Безопасного DNS (замена DNS на физическом адаптере + DoH Windows 11), он может конфликтовать с DNS-перехватом `sing-box` и приводить к разрешению VPN-доменов мимо туннеля.

**Архитектура бесконфликтной совместной работы (проверено по `bol-van/zapret2/docs/manual.en.md` и `sing-box v1.14.6`):**

1. **Жёсткая изоляция `winws2` на уровне ядра WinDivert через `--wf-raw-filter`:**
   По официальному руководству `zapret2` (`docs/manual.en.md`), у `winws2` есть параметр:
   > `--wf-raw-filter=<filter>` — частичный WinDivert-фильтр, который объединяется с итоговым фильтром конструктора (`--wf-tcp-out`, `--wf-udp-out`, `--wf-raw-part`) по логическому **И (`AND`)**. Допускается один раз.

   Это идеальный механизм для `ReopenService`:
   - Запустить `sing-box` первым → дождаться появления адаптера `ReopenTun` → получить его `ifIndex` через Windows IP Helper API (`ConvertInterfaceAliasToLuid` + `ConvertInterfaceLuidToIndex` или `GetAdaptersAddresses`).
   - Получить IP-адрес(а) активного VPN-сервера (всех активных outbound-серверов, если включён `urltest`, предварительно разрешённых через прямой DoH).
   - Передать в `winws2` аргумент `--wf-raw-filter`, который на уровне ядра **полностью исключает** и интерфейс Wintun, и трафик к VPN-серверу:
     ```text
     --wf-raw-filter="ifIdx != <WINTUN_IFIDX> and (not ip or ip.DstAddr != <VPN_IPV4>) and (not ipv6 or ipv6.DstAddr != <VPN_IPV6>)"
     ```
     *(Если VPN-серверов несколько, например в группе `urltest`, исключаем все их IP: `ip.DstAddr != IP1 and ip.DstAddr != IP2 ...`; дополнительный рубеж защиты на уровне профилей `winws2` — `--ipset-exclude-ip=<VPN_IPS>`).*
   - Дополнительно `--wf-filter-lan=1` (включён в `winws2` по умолчанию) отсекает неглобальные адреса, а явный `ifIdx != <WINTUN_IFIDX>` гарантирует, что ни один пакет с публичным адресом назначения, идущий *внутрь* `ReopenTun`, не попадёт в `winws2`.
   - При этом трафик доменов с маршрутом **«Обход»**, выходящий из `sing-box` через `outbound: "direct"` на физический интерфейс (`ifIdx = <PHYS_IFIDX>`), **нормально перехватывается `winws2`** на физическом адаптере и получает DPI-десинхронизацию по своему `--hostlist`!

2. **Взаимное исключение доменов (ТЗ п. 7.4):**
   - `ReopenService` формирует единую таблицу маршрутизации сервисов: каждый сервис имеет ровно один маршрут (`bypass` | `vpn` | `direct`).
   - Домены с маршрутом `vpn` попадают **только** в `sing-box` (`route.rules` → `proxy`, `dns.rules` → `dns-proxy`) и **исключаются** из всех `--hostlist` процесса `winws2`.
   - Домены с маршрутом `bypass` попадают в `--hostlist` процесса `winws2`, а в `sing-box` идут через `outbound: "direct"` и резолвятся через `dns-direct` (прямой DoH).
   - **Важный нюанс про `route_exclude_address` vs прямой трафик:** если `sing-box` работает в режиме TUN со всеми маршрутами через TUN, прямой трафик (`direct`) заходит в `sing-box` через Wintun, `sing-box` делает `sniff` (получает SNI/домен), определяет маршрут `direct` и открывает новое TCP/UDP соединение на физическом интерфейсе (`auto_detect_interface: true`). Именно это исходящее соединение на физическом интерфейсе и обрабатывает `winws2`!
   - *Нюанс с TLS ClientHello / Kyber:* при таком проходе `sing-box` пересылает оригинальный байтовый поток TLS ClientHello клиента (включая Chrome/Edge Kyber), потому что не терминирует TLS, а делает L4-проксирование (`direct` outbound). Однако фрагментация на границе TCP-сегментов при прохождении через `sing-box` может отличаться от прямого сокета браузера — поведение стратегий `winws2` (особенно `multisplit` с многопакетным Kyber ClientHello) при одновременной работе `sing-box` **не проверено** и подлежит обязательной сквозной проверке на этапе 6!
   - *Запасной вариант (если сквозная проверка покажет деградацию стратегий `winws2` через `sing-box direct`):* перенаправлять `sing-box` в режим `route_address` (не `0.0.0.0/0`, а только CIDR-диапазоны или FakeIP `198.18.0.0/15` для VPN-доменов, когда выбран режим «Только заблокированное»). В таком режиме весь трафик «Обход» вообще не заходит в Wintun, а идёт напрямую с физического адаптера в `winws2`, а через Wintun идут только DNS-запросы (`172.19.0.2`) и FakeIP-адреса VPN-доменов (`198.18.0.0/15`). Зафиксировать как план Б в `docs/DECISIONS.md` по результатам живого теста этапа 6.

3. **Матрица DNS (ТЗ п. 7.5):**
   - **Обход ВКЛ + VPN ВЫКЛ:** адаптерный безопасный DNS (IPv4 `1.1.1.1, 8.8.8.8` + IPv6 `2606:4700:4700::1111, 2001:4860:4860::8888` + DoH на Windows 11) со снимком и откатом.
   - **Обход ВКЛ + VPN ВКЛ:** `ReopenService` откатывает/приостанавливает адаптерную замену DNS на физических интерфейсах (чтобы не дублировать и не мешать), весь DNS обслуживает `sing-box` (`dns_mode: "hijack"` + `strict_route: true` + `hijack-dns`):
     - домены VPN-сервисов → `dns-proxy` (DoH `1.1.1.1` через `detour: "proxy"`);
     - российские домены, домены «Обход» и остальные прямые домены → `dns-direct` (DoH `1.1.1.1` напрямую без `detour`; при блокировке `1.1.1.1` у провайдера — фоллбэк на `8.8.8.8` DoH или локальный DNS).
     - *Замечание:* если провайдер в РФ блокирует прямой DoH к `1.1.1.1` (TCP 443), запрос `dns-direct` идёт на физический адаптер, где при необходимости может быть защищён либо переключением на `8.8.8.8` / `dns.quad9.net` (`9.9.9.9`), либо (для режима «Весь трафик») резолвингом через `dns-proxy` для не-RU доменов.
   - **Обход ВЫКЛ + VPN ВКЛ:** DNS обслуживает `sing-box`, `winws2` остановлен.
   - **Обход ВЫКЛ + VPN ВЫКЛ:** `sing-box` и `winws2` остановлены, снимок DNS восстановлен.

4. **Порядок запуска и смены сервера при `Обход + VPN`:**
   1. Запустить `sing-box` → дождаться создания `ReopenTun` и получить `ifIdx`.
   2. Собрать список IP всех активных VPN-серверов.
   3. Запустить (или перезапустить) `winws2` с актуальным `--wf-raw-filter`.
   4. При смене VPN-сервера или перезапуске `sing-box` (который может получить новый `ifIdx`) — автоматически пересобрать `--wf-raw-filter` и перезапустить `winws2`.
   - **Статус живой проверки связки `winws2` + `sing-box v1.14.6`:** **«не проверено»** (требуется тест с правами администратора на этапе 6).

---

## 3. Проверенные JSON-шаблоны конфигов `sing-box v1.14.6`

Все шаблоны ниже строго соответствуют схеме **`sing-box v1.14.6`** (без единого deprecated-поля из `1.10`–`1.14`):
- нет `geoip`/`geosite`, нет `inet4_address`/`inet6_address`, нет `inbound.sniff`, нет `block`/`dns` outbound, нет legacy DNS `address`, нет `dns.rules[].outbound`, нет `dns.independent_cache`, нет `cache_file.store_rdrc`, нет `rule_set[].download_detour`, нет `"detour": "direct"` на прямых dialer'ах;
- `clash_api` **выключен** и постоянный локальный `mixed`-порт **не открывается** (согласно ТЗ п. 7.1).

Перед боевым запуском служба `ReopenService` должна проверять сгенерированный конфиг командой:
```powershell
sing-box.exe check -c "%ProgramData%\Reopen\sing-box.json"
```

### 3.1 Режим A — «Только заблокированное» (`vpnScope = "blocked"`, по умолчанию)

Логика:
- Через `proxy` идут **только** домены сервисов с маршрутом VPN (`vpnOnly` + выбранные пользователем на экране 06).
- Частные сети (`ip_is_private`), RU-домены (`geosite-category-ru`, `geosite-tld-ru`), RU-IP (`geoip-ru`) и **весь остальной трафик** (включая сервисы режима «Обход») идут через `direct`.
- DNS разделён: VPN-домены резолвятся через `dns-proxy` (DoH через `proxy`), всё остальное — через `dns-direct` (прямой DoH).

```json
{
  "log": {
    "level": "warn",
    "timestamp": true
  },
  "http_clients": [
    {
      "tag": "http-proxy",
      "detour": "proxy"
    }
  ],
  "dns": {
    "servers": [
      {
        "tag": "dns-direct",
        "type": "https",
        "server": "1.1.1.1",
        "server_port": 443,
        "path": "/dns-query"
      },
      {
        "tag": "dns-proxy",
        "type": "https",
        "server": "1.1.1.1",
        "server_port": 443,
        "path": "/dns-query",
        "detour": "proxy"
      }
    ],
    "rules": [
      {
        "rule_set": [
          "geosite-category-ru",
          "geosite-tld-ru"
        ],
        "action": "route",
        "server": "dns-direct"
      },
      {
        "rule_set": [
          "reopen-vpn-domains"
        ],
        "action": "route",
        "server": "dns-proxy"
      }
    ],
    "final": "dns-direct",
    "strategy": "prefer_ipv4",
    "timeout": "5s"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "interface_name": "ReopenTun",
      "address": [
        "172.19.0.1/30",
        "fdfe:dcba:9876::1/126"
      ],
      "mtu": 1400,
      "auto_route": true,
      "strict_route": true,
      "dns_mode": "hijack",
      "stack": "mixed",
      "route_exclude_address": [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10"
      ]
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "proxy",
      "server": "vpn.example.com",
      "server_port": 443,
      "uuid": "00000000-0000-0000-0000-000000000000",
      "flow": "xtls-rprx-vision",
      "tls": {
        "enabled": true,
        "server_name": "www.microsoft.com",
        "utls": {
          "enabled": true,
          "fingerprint": "chrome"
        },
        "reality": {
          "enabled": true,
          "public_key": "PUBLIC_KEY_HERE",
          "short_id": "01234567"
        }
      }
    },
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "auto_detect_interface": true,
    "default_domain_resolver": "dns-direct",
    "default_http_client": "http-proxy",
    "rule_set": [
      {
        "type": "inline",
        "tag": "reopen-vpn-domains",
        "rules": [
          {
            "domain_suffix": [
              "openai.com",
              "chatgpt.com",
              "claude.ai",
              "anthropic.com",
              "instagram.com",
              "cdninstagram.com"
            ]
          }
        ]
      },
      {
        "type": "remote",
        "tag": "geosite-category-ru",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
        "initial_path": "C:\\Program Files\\Reopen\\rules\\geosite-category-ru.srs",
        "http_client": "http-proxy",
        "update_interval": "7d"
      },
      {
        "type": "remote",
        "tag": "geosite-tld-ru",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-tld-ru.srs",
        "initial_path": "C:\\Program Files\\Reopen\\rules\\geosite-tld-ru.srs",
        "http_client": "http-proxy",
        "update_interval": "7d"
      },
      {
        "type": "remote",
        "tag": "geoip-ru",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
        "initial_path": "C:\\Program Files\\Reopen\\rules\\geoip-ru.srs",
        "http_client": "http-proxy",
        "update_interval": "7d"
      }
    ],
    "rules": [
      {
        "action": "sniff"
      },
      {
        "protocol": "dns",
        "action": "hijack-dns"
      },
      {
        "ip_is_private": true,
        "action": "route",
        "outbound": "direct"
      },
      {
        "rule_set": [
          "geosite-category-ru",
          "geosite-tld-ru",
          "geoip-ru"
        ],
        "action": "route",
        "outbound": "direct"
      },
      {
        "rule_set": [
          "reopen-vpn-domains"
        ],
        "action": "route",
        "outbound": "proxy"
      }
    ],
    "final": "direct"
  },
  "experimental": {
    "cache_file": {
      "enabled": true,
      "path": "C:\\ProgramData\\Reopen\\sing-box-cache.db",
      "store_dns": true
    }
  }
}
```

> **Примечание о `reopen-vpn-domains`:** Использование `type: "inline"` (доступно с `sing-box 1.10.0`) позволяет переиспользовать один список доменов одновременно и в `dns.rules`, и в `route.rules`, не дублируя его в JSON и не создавая лишних файлов. Если у сервиса в каталоге также есть известные IP-подсети (например, Telegram DC CIDR), их можно добавить в отдельный inline rule-set `reopen-vpn-ips` и ссылаться на него **только** в `route.rules` (не в `dns.rules`).

### 3.2 Режим B — «Весь трафик» (`vpnScope = "all"`, флаг `ruDirect`)

Логика:
- `route.final = "proxy"`, `dns.final = "dns-proxy"` (весь трафик и DNS идут через VPN, без утечек).
- Частные сети (`ip_is_private: true`) всегда идут `direct`.
- **Если `ruDirect = true` (включено по умолчанию в ТЗ п. 7.4):**
  - добавляются rule-sets `geosite-category-ru`, `geosite-tld-ru`, `geoip-ru`;
  - в `dns.rules` добавляется правило `{ "rule_set": ["geosite-category-ru", "geosite-tld-ru"], "action": "route", "server": "dns-direct" }` (чтобы российские банки и Госуслуги получали локальные CDN-адреса и не отваливались);
  - в `route.rules` добавляется правило `{ "rule_set": ["geosite-category-ru", "geosite-tld-ru", "geoip-ru"], "action": "route", "outbound": "direct" }`.
- **Если `ruDirect = false`:**
  - `geosite-category-ru`, `geosite-tld-ru`, `geoip-ru` не подключаются;
  - `dns.rules` пуст (весь клиентский DNS идёт в `dns-proxy`, а `dns-direct` используется только через `route.default_domain_resolver` для резолва хостнейма самого VPN-сервера!).

```json
{
  "log": {
    "level": "warn",
    "timestamp": true
  },
  "http_clients": [
    {
      "tag": "http-proxy",
      "detour": "proxy"
    }
  ],
  "dns": {
    "servers": [
      {
        "tag": "dns-direct",
        "type": "https",
        "server": "1.1.1.1",
        "server_port": 443,
        "path": "/dns-query"
      },
      {
        "tag": "dns-proxy",
        "type": "https",
        "server": "1.1.1.1",
        "server_port": 443,
        "path": "/dns-query",
        "detour": "proxy"
      }
    ],
    "rules": [
      {
        "rule_set": [
          "geosite-category-ru",
          "geosite-tld-ru"
        ],
        "action": "route",
        "server": "dns-direct"
      }
    ],
    "final": "dns-proxy",
    "strategy": "prefer_ipv4",
    "timeout": "5s"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "interface_name": "ReopenTun",
      "address": [
        "172.19.0.1/30",
        "fdfe:dcba:9876::1/126"
      ],
      "mtu": 1400,
      "auto_route": true,
      "strict_route": true,
      "dns_mode": "hijack",
      "stack": "mixed",
      "route_exclude_address": [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10"
      ]
    }
  ],
  "outbounds": [
    {
      "type": "vless",
      "tag": "proxy",
      "server": "vpn.example.com",
      "server_port": 443,
      "uuid": "00000000-0000-0000-0000-000000000000",
      "flow": "xtls-rprx-vision",
      "tls": {
        "enabled": true,
        "server_name": "www.microsoft.com",
        "utls": {
          "enabled": true,
          "fingerprint": "chrome"
        },
        "reality": {
          "enabled": true,
          "public_key": "PUBLIC_KEY_HERE",
          "short_id": "01234567"
        }
      }
    },
    {
      "type": "direct",
      "tag": "direct"
    }
  ],
  "route": {
    "auto_detect_interface": true,
    "default_domain_resolver": "dns-direct",
    "default_http_client": "http-proxy",
    "rule_set": [
      {
        "type": "remote",
        "tag": "geosite-category-ru",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
        "initial_path": "C:\\Program Files\\Reopen\\rules\\geosite-category-ru.srs",
        "http_client": "http-proxy",
        "update_interval": "7d"
      },
      {
        "type": "remote",
        "tag": "geosite-tld-ru",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-tld-ru.srs",
        "initial_path": "C:\\Program Files\\Reopen\\rules\\geosite-tld-ru.srs",
        "http_client": "http-proxy",
        "update_interval": "7d"
      },
      {
        "type": "remote",
        "tag": "geoip-ru",
        "format": "binary",
        "url": "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
        "initial_path": "C:\\Program Files\\Reopen\\rules\\geoip-ru.srs",
        "http_client": "http-proxy",
        "update_interval": "7d"
      }
    ],
    "rules": [
      {
        "action": "sniff"
      },
      {
        "protocol": "dns",
        "action": "hijack-dns"
      },
      {
        "ip_is_private": true,
        "action": "route",
        "outbound": "direct"
      },
      {
        "rule_set": [
          "geosite-category-ru",
          "geosite-tld-ru",
          "geoip-ru"
        ],
        "action": "route",
        "outbound": "direct"
      }
    ],
    "final": "proxy"
  },
  "experimental": {
    "cache_file": {
      "enabled": true,
      "path": "C:\\ProgramData\\Reopen\\sing-box-cache.db",
      "store_dns": true
    }
  }
}
```

> **Учёт пользовательского маршрута «Напрямую» в режиме B:** если пользователь на экране 06 явно поставил отдельному сервису маршрут `direct`, его домены помещаются в inline rule-set `reopen-direct-domains` и добавляются в то же правило `direct` (в `dns.rules` и `route.rules`).

### 3.3 Группа `urltest` («Авто: самый быстрый») и измерение пинга через прокси

**Конфигурация `urltest` outbound** (проверено по `docs/configuration/outbound/urltest.md` тега `v1.14.6`):

```json
{
  "outbounds": [
    {
      "type": "urltest",
      "tag": "proxy",
      "outbounds": [
        "srv-nl-1",
        "srv-de-2",
        "srv-fi-3"
      ],
      "url": "https://www.gstatic.com/generate_204",
      "interval": "3m",
      "tolerance": 50,
      "idle_timeout": "30m",
      "interrupt_exist_connections": false
    },
    { "type": "vless", "tag": "srv-nl-1", "...": "..." },
    { "type": "vless", "tag": "srv-de-2", "...": "..." },
    { "type": "hysteria2", "tag": "srv-fi-3", "...": "..." },
    { "type": "direct", "tag": "direct" }
  ]
}
```

- `url`: URL для HTTP 204-теста (по умолчанию `https://www.gstatic.com/generate_204`; запасной вариант `https://cp.cloudflare.com/generate_204`).
- `interval`: период автотестирования (по умолчанию `3m`).
- `tolerance`: порог гистерезиса в мс (`50`), чтобы не дёргать активный сервер из-за мелких колебаний пинга.
- `idle_timeout`: прекращает фоновые тесты после простоя (`30m`).
- `interrupt_exist_connections`: `false` — не рвать уже открытые TCP-сессии (звонки, загрузки) при переключении сервера.

**Архитектурный нюанс (ТЗ п. 7.1 vs п. 7.3) — как измерять URL-пинг каждого сервера для UI-бейджей (`<80 мс` / `<200 мс` / `>200 мс`) при выключенном `clash_api` и без открытого `mixed`-порта:**

Есть два инженерных решения (зафиксировать выбор в `docs/DECISIONS.md`):

1. **Вариант 1 (рекомендуемый, строго соблюдает п. 7.1 — ноль портов на основном TUN-процессе): Эфемерный probe-процесс `sing-box`**
   - Когда пользователь импортирует подписку или нажимает «Обновить/Проверить пинг» (даже если VPN сейчас выключен!), `ReopenService` генерирует временный минимальный конфиг **без TUN**, со всеми серверами и одним локальным `socks` inbound на `127.0.0.1:<ephemeral_port>` (с динамической маршрутизацией по `auth_user` = `server_tag`!).
   - Rust-код службы параллельно (с ограничением concurrency, например 8) шлёт `GET https://www.gstatic.com/generate_204` через SOCKS5 `127.0.0.1:<ephemeral_port>` с `username = <server_tag>` (каждый сервер маршрутизируется правилом `{ "auth_user": ["srv-nl-1"], "outbound": "srv-nl-1" }`), замеряет время ответа (TTFB) с таймаутом 4–5 с и **сразу завершает** временный `sing-box.exe`.
   - **Плюсы:** работает и при выключенном VPN, не трогает основной TUN-процесс, ноль постоянно открытых портов, полностью соответствует п. 7.1, позволяет точно диагностировать ошибку на уровне протокола (см. ТЗ п. 7.2 — отличить «сервер недоступен» от «протокол режется DPI»).

2. **Вариант 2 (альтернатива на базе новинки `sing-box 1.14.0`): нативный gRPC-сервис `services[].type == "api"`**
   - В `sing-box v1.14.0+` появился нативный gRPC API (`docs/configuration/service/api.md`, `daemon/started_service.proto`), отдельный от `clash_api`.
   - Он поддерживает методы `rpc URLTest(URLTestRequest)` и `rpc SelectOutbound(SelectOutboundRequest)` и возвращает `OutboundGroupItem { tag, type, urlTestTime, urlTestDelay }`.
   - Требует локального TCP-листенера `127.0.0.1:<random_port>` с криптостойким `secret` (Bearer-токен) и `dashboard: { "enabled": false }`, и работает только пока запущен основной процесс `sing-box`.
   - Хорошо дополняет Вариант 1, если понадобится мгновенное переключение серверов без перезапуска TUN-интерфейса.

---

## 4. Точные спецификации VPN URI и форматов подписок

### 4.1 Общие требования к парсерам (ТЗ п. 7.2)

- Всегда выполнять `trim()`, удалять невидимые Unicode-символы (BOM `\uFEFF`, `\r`), корректно декодировать percent-encoding (`%2F`, `%20`, UTF-8 эмодзи и кириллицу в `#remark`).
- Поддерживать **IPv6-хосты** в квадратных скобках (`[2001:db8::1]:443`).
- Не падать на лишних/неизвестных query-параметрах — игнорировать неизвестные, сохранять строгие валидации обязательных полей (порт `1..=65535`, непустой хост, валидный UUID/ключ).
- Никогда не логировать распарсенные секреты (`uuid`, `password`, `private_key`, `pre_shared_key`, `obfs-password`).

### 4.2 `vless://`

**Стандарт:** XTLS/Xray-core VLESS Sharing Link Proposal (Discussion #716) + расширения REALITY.  
**Формат:**
```text
vless://<uuid>@<host>:<port>?<query-params>#<url-encoded-remark>
```

| Query-параметр | Значения | Маппинг в `sing-box v1.14.6` (`type: "vless"`) |
|---|---|---|
| `encryption` | `none` (по умолчанию; др. значения — предупреждение/ошибка, т.к. sing-box поддерживает VLESS без шифрования полезной нагрузки) | не передаётся |
| `flow` | `""`, `xtls-rprx-vision`, `xtls-rprx-vision-udp443` (нормализовать `-udp443` → `xtls-rprx-vision`) | `"flow": "xtls-rprx-vision"` |
| `type` | `tcp` / `raw` (по умолчанию), `ws`, `grpc`, `httpupgrade`, `h2` / `http`, `quic`, **`xhttp` / `splithttp`**, `kcp` | `transport.type`: `"ws"`, `"grpc"`, `"httpupgrade"`, `"http"`, `"quic"` (для `tcp`/`raw` — не задавать `transport`). **ВНИМАНИЕ:** `xhttp` / `splithttp` **НЕ поддерживается** официальным `SagerNet/sing-box` (PR #4326 отклонён upstream) → вернуть понятную ошибку пользователю («Транспорт XHTTP не поддерживается этим клиентом — попросите у продавца ссылку VLESS Reality TCP/gRPC/WS»). `kcp` (mKCP) тоже не поддерживается sing-box. |
| `security` | `none` (по умолчанию), `tls`, `reality` | `"tls": { "enabled": true, ... }` для `tls` и `reality` |
| `sni` | домен SNI (fallback: `<host>`, если не IP) | `"tls.server_name"` |
| `alpn` | через запятую, напр. `h2,http/1.1` (URL-decoded) | `"tls.alpn": ["h2", "http/1.1"]` |
| `fp` | `chrome`, `firefox`, `edge`, `safari`, `ios`, `android`, `360`, `qq`, `random`, `randomized` | `"tls.utls": { "enabled": true, "fingerprint": "<fp>" }` (для `reality` **обязателен** uTLS! Если `fp` пуст при `security=reality` — подставить `"chrome"`). *Удалённые в 1.10 значения `chrome_pq*`/`chrome_psk*` маппить в `"chrome"`.* |
| `allowInsecure` / `insecure` | `1` / `true` | `"tls.insecure": true` (только для `tls`, не имеет смысла для `reality`) |
| `pbk` | X25519 public key (base64url) | `"tls.reality": { "enabled": true, "public_key": "<pbk>", "short_id": "<sid>" }` |
| `sid` | hex-строка 0–16 символов (0–8 байт; может быть пустой `""`) | `"tls.reality.short_id"` |
| `spx` | Xray Reality `spiderX` (напр. `/`) | Игнорировать (в `sing-box` Reality-клиенте поле отсутствует и не требуется для рукопожатия) |
| `host` | HTTP Host (для `ws`, `httpupgrade`, `h2`/`http`, `tcp`+`headerType=http`) | Для `ws`/`httpupgrade`: `"transport.headers": { "Host": "<host>" }` (для `httpupgrade` также `"transport.host": "<host>"`); для `http`: `"transport.host": ["<host>"]` |
| `path` | путь URI (для `ws`, `httpupgrade`, `h2`/`http`; URL-decode; если `ws` содержит `?ed=2048` — вырезать и записать `"max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol"`) | `"transport.path"` |
| `serviceName` | имя gRPC-сервиса (при `type=grpc`) | `"transport.service_name"` |
| `packetEncoding` | `xudp` (дефолт), `packetaddr`, `none` | `"packet_encoding"` |

### 4.3 `vmess://`

**Формат V2RayN v2:** `vmess://<base64(JSON)>` (поддерживать standard и URL-safe Base64, с `=` и без).  
*(Также в редких случаях встречается формат Shadowrocket / стандартный URI `vmess://uuid@host:port?...#remark` — можно поддержать как вторичный fallback).*

**Поля декодированного JSON (V2RayN v2):**
```json
{
  "v": "2",
  "ps": "DE Frankfurt",
  "add": "example.com",
  "port": 443,
  "id": "b831381d-6324-4d53-ad4f-8cda98b3f811",
  "aid": 0,
  "scy": "auto",
  "net": "ws",
  "type": "none",
  "host": "cdn.example.com",
  "path": "/ws",
  "tls": "tls",
  "sni": "cdn.example.com",
  "alpn": "h2,http/1.1",
  "fp": "chrome"
}
```
- **Критические нюансы парсинга:** `port` и `aid` в реальных ссылках приходят как **числом** (`443`, `0`), так и **строкой** (`"443"`, `"0"`), иногда `aid` вообще отсутствует (считать `0`).
- **Маппинг в `sing-box` (`type: "vmess"`):**
  - `add` → `server`, `port` → `server_port`, `id` → `uuid`, `aid` → `alter_id`, `scy` (по умолчанию `"auto"`) → `security` (`auto`, `none`, `zero`, `aes-128-gcm`, `chacha20-poly1305`, legacy `aes-128-ctr`).
  - `tls == "tls"` → `tls: { enabled: true, server_name: sni || host || add, alpn: ..., utls: (если fp задан) }`.
  - `net`: `tcp` (если `type == "http"` → `transport: { type: "http", host: [...], path }`), `ws` → `transport: { type: "ws", path, headers: { Host } }`, `grpc` → `transport: { type: "grpc", service_name: path }`, `h2` → `transport: { type: "http", host: [...], path }`, `httpupgrade` → `transport: { type: "httpupgrade", host, path }`, `quic` → `transport: { type: "quic" }`.

### 4.4 `trojan://`

**Формат:**
```text
trojan://<url-encoded-password>@<host>:<port>?<query-params>#<remark>
```
- **TLS по умолчанию ВКЛЮЧЁН** (если явно не задано `security=none`).
- **Query-параметры:**
  - `sni` (или legacy `peer`) → `tls.server_name` (fallback: `<host>`).
  - `allowInsecure` / `insecure` (`1` / `true`) → `tls.insecure: true`.
  - `alpn` → `tls.alpn` (список через запятую).
  - `fp` → `tls.utls: { enabled: true, fingerprint }`.
  - `security=reality` + `pbk` + `sid` (+ `fp`, по умолчанию `"chrome"`) → `tls.reality` (поддерживается в `sing-box` на `trojan` через общий блок `tls`).
  - `type`: `tcp` (дефолт), `ws` (`host`, `path`), `grpc` (`serviceName`), `httpupgrade` (`host`, `path`), `h2`/`http` (`host`, `path`).
- **Маппинг в `sing-box`:** `type: "trojan"`, `server`, `server_port`, `password` (URL-decoded!), `tls`, `transport` (если не `tcp`).

### 4.5 `ss://` (Shadowsocks: SIP002, SIP022 / 2022 и Legacy Base64)

Парсер должен распознавать **все три** формата:

1. **SIP002 (стандартный AEAD/legacy):**
   ```text
   ss://<base64url(method:password)>@<host>:<port>/?plugin=<url-encoded-plugin>#<remark>
   ```
   *(Userinfo без двоеточия `:` → декодировать Base64/Base64URL, разделить по **первому** `:` на `method` и `password`).*

2. **SIP022 / Shadowsocks 2022 (открытый текст в userinfo, НЕ кодировать в Base64URL!):**
   ```text
   ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.168.100.1:8888#Example
   ```
   *(Userinfo содержит двоеточие `:` → разделить по первому `:`; левая часть — `method`, правая часть — URL-decode → `password` [Base64 PSK или `serverPSK:userPSK` для multi-user SS-2022!]).*

3. **Legacy Full-Base64:**
   ```text
   ss://<base64(method:password@host:port)>#<remark>
   ```
   *(Нет `@` в части до `?`/`#` → декодировать всю строку после `ss://` как Base64, затем разобрать `method:password@host:port`, где разбиение `@` — по **последнему** `@`, чтобы пароли с `@` не ломались!).*

- **Поддерживаемые в `sing-box v1.14.6` шифры (`method`):**
  - **2022:** `2022-blake3-aes-128-gcm` (16-байт PSK), `2022-blake3-aes-256-gcm` (32-байт PSK), `2022-blake3-chacha20-poly1305` (32-байт PSK).
  - **AEAD:** `aes-128-gcm`, `aes-192-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`, `none`.
  - **Legacy:** `aes-128-ctr`, `aes-192-ctr`, `aes-256-ctr`, `aes-128-cfb`, `aes-192-cfb`, `aes-256-cfb`, `rc4-md5`, `chacha20-ietf`, `xchacha20`.
- **SIP003 `plugin`:** query `?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dexample.com` → разделить по первому `;`: `plugin` = `"obfs-local"` (или `"simple-obfs"` → нормализовать в `"obfs-local"`, `"v2ray-plugin"`), `plugin_opts` = остаток строки после `;`. *В `sing-box` встроены только `obfs-local` и `v2ray-plugin`.*

### 4.6 `hysteria2://` и `hy2://`

**Официальная спецификация:** `https://v2.hysteria.network/docs/developers/URI-Scheme/`  
**Формат:**
```text
hysteria2://[auth@]hostname[:port][,mport-list]/?[key=value]&...[#remark]
hy2://[auth@]hostname[:port]/?[key=value]&...[#remark]
```
- **Схема:** `hysteria2://` и `hy2://` полностью эквивалентны.
- **Порт по умолчанию:** `443`.
- **Port Hopping:** в URI может задаваться через запятую после порта (`host:443,5000-6000`) или через query-параметр `mport=5000-6000,7000`. В `sing-box` (`server_ports`, с `1.11.0`) используется двоеточие для диапазона: `["5000:6000", "7000:7000"]` (и `server_port` опускается, т.к. конфликтует с `server_ports`!).
- **Auth (`[auth@]`):** URL-decode. Если это `username:password` (Hysteria2 userpass), в `sing-box` передаётся **целиком строкой `"username:password"` в поле `password`** (подтверждено в `docs/configuration/outbound/hysteria2.md`).
- **Query-параметры:**
  - `obfs`: `salamander` или `gecko` (в `sing-box 1.14.0+` поддерживаются оба) + `obfs-password` → `"obfs": { "type": "...", "password": "..." }`.
  - `sni` → `"tls.server_name"` (по умолчанию `hostname`).
  - `insecure`: `1` / `true` → `"tls.insecure": true`.
  - `pinSHA256`: **важное несовпадение форматов!** В URI Hysteria2 `pinSHA256` — это hex-хэш (с двоеточиями или без) **всего X.509-сертификата**, а в `sing-box 1.13+` поле `tls.certificate_public_key_sha256` принимает Base64-хэш **публичного ключа (SPKI)**! Поэтому `pinSHA256` из URI нельзя слепо подставлять в `certificate_public_key_sha256` — нужно либо показывать предупреждение (или не поддерживать без валидации), не подменяя тихо на `insecure: true`.
  - `ech` (Base64 ECH config list) → `"tls.ech": { "enabled": true, "config": [...] }`.
  - `up` / `down` (опциональные нестандартные параметры, напр. `upmbps`/`downmbps`) → `up_mbps` / `down_mbps` (если не заданы — `sing-box` использует BBR, что безопасно и рекомендуется).
- **TLS:** обязателен (`"tls": { "enabled": true, "server_name": "..." }`).

### 4.7 `tuic://`

**Де-факто стандарт (TUIC v5):**
```text
tuic://<uuid>:<password>@<host>:<port>?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=example.com&allow_insecure=0#remark
```
- **Маппинг в `sing-box v1.14.6` (`type: "tuic"`):**
  - `uuid` → `uuid`, `password` (URL-decoded; может быть пустым) → `password`.
  - `congestion_control`: `cubic` (по умолчанию), `bbr`, `new_reno`.
  - `udp_relay_mode`: `native` (по умолчанию) или `quic`.
  - `alpn`: напр. `h3` → `"tls.alpn": ["h3"]`.
  - `sni` → `"tls.server_name"`.
  - `disable_sni=1` → `"tls.disable_sni": true`.
  - `allow_insecure=1` (или `insecure=1`) → `"tls.insecure": true`.
  - `reduce_rtt=1` → `"zero_rtt_handshake": true`.
  - `"tls": { "enabled": true, ... }` обязателен.

### 4.8 `wireguard://`

**Формат share-link (v2rayN / NekoBox / Shadowrocket):**
```text
wireguard://<url-encoded-private_key>@<host>:<port>?publickey=<peer_pub>&address=10.0.0.2/32,fd00::2/128&presharedkey=<psk>&mtu=1408&reserved=0,0,0#remark
```
- **Критично для `sing-box v1.14.6`:** `outbounds[].type == "wireguard"` **УДАЛЁН в `sing-box 1.13.0`**!
- WireGuard генерируется исключительно в верхнеуровневый массив **`endpoints[]`**:
  ```json
  {
    "endpoints": [
      {
        "type": "wireguard",
        "tag": "proxy",
        "system": false,
        "mtu": 1408,
        "address": ["10.0.0.2/32"],
        "private_key": "<private_key>",
        "peers": [
          {
            "address": "<host>",
            "port": 51820,
            "public_key": "<publickey>",
            "pre_shared_key": "<presharedkey>",
            "allowed_ips": ["0.0.0.0/0", "::/0"],
            "persistent_keepalive_interval": 25,
            "reserved": [0, 0, 0]
          }
        ]
      }
    ]
  }
  ```
- Поле `reserved` может приходить как `1,2,3` (массив 3 байт `u8`) или Base64 3 байт (декодировать оба варианта); `address` — разделить по запятой, добавить `/32` (IPv4) или `/128` (IPv6), если маска не указана.
- `system: false` — использовать встроенный userspace-стек WireGuard, чтобы не создавать второй системный Wintun-адаптер поверх `ReopenTun`.
- **Важно для UI (ТЗ п. 7.2):** если тест соединения WireGuard-сервера падает по таймауту при доступном интернете (особенно в РФ), показывать подсказку о возможной DPI-блокировке протокола WireGuard. *(Примечание: `urltest` может ссылаться на tag endpoint'а `wireguard` — требуется проверить в `sing-box check` на этапе 6, статус: **«не проверено»**).*

### 4.9 Закрытые/зашифрованные форматы (`happ://crypt...`)

По официальной документации Happ (`happ.su`):
- Закрытые ссылки Happ используют префиксы **`happ://crypt/`**, **`happ://crypt2/`**, **`happ://crypt3/`**, **`happ://crypt4/`**, **`happ://crypt5/`** (а также возможные `happ://add/...` для deep-link обёртки).
- Зашифрованы RSA-4096 с приватным ключом внутри приложения Happ, расшифровке сторонними клиентами не подлежат.
- **Паттерн детекции (case-insensitive):**
  ```regex
  ^happ://crypt\d*/
  ```
  *(Дополнительно можно распознавать `^happ://` в целом: если `^happ://add/(.+)$` — извлечь вложенный HTTPS URL, если `^happ://crypt` — сразу вернуть ошибку импорта).*
- **Реакция Reopen (ТЗ п. 7.2):** вернуть структурированный код ошибки `ImportError::EncryptedHappFormat` → UI показывает дружелюбное локализованное сообщение: *«Этот формат зашифрован приложением Happ — попросите у продавца обычную ссылку или подписку»*.

### 4.10 Форматы подписок, HTTP-заголовки и поведение `User-Agent`

#### А. Форматы тела ответа подписки (порядок автодетекции)

1. **sing-box JSON:** начинается с `{`, парсится как JSON, содержит массив `outbounds` (и/или `endpoints`). Извлекать только прокси-узлы (`vless`, `vmess`, `trojan`, `shadowsocks`, `hysteria2`, `tuic`, `wireguard` в `endpoints`), **игнорируя** чужие `inbounds`, `dns`, `route`, `experimental`, `direct`, `block`, `selector`, `urltest` — маршрутизацию и TUN всегда генерирует сам Reopen!
2. **Clash / Mihomo YAML:** парсится как YAML и содержит корневой ключ `proxies:` (список объектов).
   - Поддержать маппинг полей Mihomo YAML → внутренняя модель `VpnServer`:
     - `type: vless` (`server`, `port`, `uuid`, `flow`, `tls`, `servername`, `alpn`, `client-fingerprint`/`fingerprint`, `skip-cert-verify`, `network`, `reality-opts.{public-key,short-id}`, `ws-opts.{path,headers}`, `grpc-opts.grpc-service-name`, `h2-opts.{host,path}`)
     - `type: vmess` (`server`, `port`, `uuid`, `alterId`, `cipher`, `tls`, `servername`, `skip-cert-verify`, `network`, `ws-opts`, `grpc-opts`, `h2-opts`)
     - `type: trojan` (`server`, `port`, `password`, `sni`, `alpn`, `client-fingerprint`/`fingerprint`, `skip-cert-verify`, `network`, `reality-opts`, `ws-opts`, `grpc-opts`)
     - `type: ss` (`server`, `port`, `cipher`, `password`, `plugin`, `plugin-opts`)
     - `type: hysteria2` (`server`, `port`, `ports`, `hop-interval`, `password`, `up`, `down`, `obfs`, `obfs-password`, `sni`, `skip-cert-verify`, `fingerprint`)
     - `type: tuic` (`server`, `port`, `uuid`, `password`, `sni`, `alpn`, `congestion-controller`, `udp-relay-mode`, `reduce-rtt`, `disable-sni`, `skip-cert-verify`)
     - `type: wireguard` (`server`, `port`, `ip`, `ipv6`, `private-key`, `public-key`, `pre-shared-key`, `reserved`, `mtu`)
3. **Plain URI list:** построчный список ссылок `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`, `hy2://`, `tuic://`, `wireguard://` (пропускать пустые строки и комментарии `#`).
4. **Base64 URI list:** декодировать тело (standard или URL-safe Base64, игнорируя переводы строк и необязательный padding `=`) → разобрать как Plain URI list.
   - *Также проверить случай, когда тело подписки — HTML-страница* (`<!DOCTYPE html>` / `<html`) — это значит, что панель отдала веб-кабинет из-за неподходящего `User-Agent` или ссылка истекла/невалидна.

#### Б. HTTP-заголовки подписки (регистронезависимо)

| Заголовок | Формат значения | Обработка в Reopen |
|---|---|---|
| **`subscription-userinfo`** | `upload=123456; download=7890123; total=107374182400; expire=1798761600` (разделитель `;`, пробелы вокруг опциональны, порядок ключей произвольный) | `upload`, `download`, `total` — байты (`u64`); `expire` — Unix timestamp в секундах (`i64`). Если `total == 0` или отсутствует — трафик безлимитный; если `expire == 0` или отсутствует — бессрочно. Остаток: `total.saturating_sub(upload + download)`. В UI: *«Осталось N ГБ · до даты»* (и предупреждение, если истёк срок или кончился трафик). |
| **`profile-update-interval`** | Целое число в **часах** (напр. `12`, `24`) | Интервал фонового автообновления подписки (ограничить разумным диапазоном: мин. `1` ч, макс. `168` ч). |
| **`profile-title`** | Обычная UTF-8 строка **или** `base64:<encoded-utf8>` (напр. `base64:UmVvcGVuIFZQTg==`) | Если начинается с `base64:` (case-insensitive) — декодировать Base64 → UTF-8. Если заголовок отсутствует — fallback на `content-disposition` (`filename*=UTF-8''...` или `filename="..."`), затем домен URL. |
| `profile-web-page-url`, `support-url` | URL | Необязательно (можно не использовать или показывать в «Подробнее»). |

#### В. Поведение `User-Agent` в Marzban и Remnawave и стратегия для Reopen

**Проверено напрямую по `Gozargah/Marzban` (`app/routers/subscription.py`):**
- `^([Cc]lash-verge|[Cc]lash[-\.]?[Mm]eta|[Ff][Ll][Cc]lash|[Mm]ihomo)` → **Clash Meta (Mihomo) YAML** (`text/yaml`)
- `^([Cc]lash|[Ss]tash)` → Clash YAML (`text/yaml`)
- `^(SFA|SFI|SFM|SFT|[Kk]aring|[Hh]iddify[Nn]ext)` → **sing-box JSON** (`application/json`) *(Обратите внимание: обычный `sing-box/...` в стандартном Marzban НЕ матчится этим регэксом, попадает в `else` → Base64 URI!)*
- `^(SS|SSR|SSD|SSS|Outline|Shadowsocks|SSconf)` → Outline JSON
- `^v2rayN/(\d+\.\d+)` (≥6.40) / `^v2rayNG/(\d+\.\d+\.\d+)` (≥1.8.18) / `^[Ss]treisand` / `^Happ/(\d+\.\d+\.\d+)` (≥1.63.1) → при включённых флагах `USE_CUSTOM_JSON_*` отдаёт **Xray JSON** (`v2ray-json`, который sing-box не понимает!), иначе **Base64 URI list** (`text/plain`).
- **Любой другой `User-Agent` (и старые `v2rayNG/1.8.16`):** `else` → **Base64 URI list** (`text/plain`)!
- *Если в `Accept` передан `text/html`* — Marzban возвращает HTML-страницу кабинета! Поэтому Reopen обязан слать `Accept: */*`.

**Проверено по документации Remnawave (`docs.rw`):**
- Remnawave использует настраиваемые **Subscription Response Rules (SRR)** (оценка сверху вниз по `user-agent` через `CONTAINS`/`EQUALS`):
  - Типовые правила: `Clash`/`Mihomo`/`Stash` → `MIHOMO` YAML; `sing-box`/`Hiddify` → `SING_BOX` JSON; `v2rayNG`/`v2rayN` → `BASE64` URI list; `happ` → `XRAY_JSON` (и часто требует HWID-заголовки).
  - Многие панели Remnawave блокируют или отдают HTML на браузерный `Mozilla/5.0` или неизвестный UA, если админ настроил белые списки клиентов.

**Рекомендуемая стратегия перебора `User-Agent` для `Reopen` (зафиксировать в `docs/DECISIONS.md`):**
1. **Запрос 1:** `User-Agent: v2rayNG/1.8.16` (с `Accept: */*`).
   - *Почему первым именно он:* на Marzban гарантированно обходит ветку `v2ray-json` (`< 1.8.18`) и возвращает чистый **Base64 URI list**; на Remnawave матчит правило `CONTAINS "v2rayNG"` → `BASE64`; на 3x-ui и большинстве провайдеров отдаёт универсальный Base64 URI list — без риска получить сломанный/устаревший `sing-box 1.10` JSON-шаблон от админа панели.
2. **Запрос 2 (если 1-й вернул 4xx/HTML/неподдерживаемый формат/0 узлов):** `User-Agent: ClashMetaForAndroid/2.11.0` (или `mihomo/1.18.0`) → получает **Clash/Mihomo YAML** (`proxies:`), который одинаково хорошо понимают и Marzban, и Remnawave, и поддерживает все современные протоколы (VLESS Reality, Hysteria2, TUIC, WireGuard).
3. **Запрос 3 (если 2-й не подошёл):** `User-Agent: SFI/1.14.6` или `HiddifyNext/2.0.5` → получает **sing-box JSON**, из которого Reopen вытаскивает только `outbounds` и `endpoints`.
4. **Запрос 4 (финальный fallback):** `User-Agent: Reopen/1.0` (чистый клиентский UA для панелей без спец-правил).
- *Предостережение про HWID:* если панель Remnawave требует HWID-заголовки (`x-hwid`) и возвращает `403`/`400` с соответствующим текстом, показывать пользователю понятное сообщение, что подписка привязана к конкретному приложению/устройству.

---

## 5. Аудит сторонних лицензий (Раздел 13 ТЗ) — совместимость с `GPL-3.0`

Все лицензии сверены напрямую с файлами `LICENSE` / `COPYING` официальных репозиториев и сайтов проектов.

| Компонент | Источник | Точная лицензия | Совместимость с `GPL-3.0` | Обязательства для `THIRD_PARTY_NOTICES.md` и дистрибутива |
|---|---|---|---|---|
| **zapret / zapret2** (`winws2.exe`, `lua/*.lua`, `files/*`, `windivert.filter/*`) | `bol-van/zapret`, `bol-van/zapret2` (`docs/LICENSE.txt`) | **MIT License** (Copyright 2016–2026 bol-van) | **Полностью совместима** | Включить текст MIT License и copyright bol-van |
| **WinDivert** (`WinDivert.dll`, `WinDivert64.sys`) | `basil00/WinDivert` (`LICENSE`) | **Dual: LGPL-3.0 OR GPL-2.0** (выбор пользователя) | **Полностью совместима** (выбираем **LGPL-3.0**) | Включить текст LGPL-3.0 + GPL-3.0, copyright Basil (`basil00`), ссылку на исходники WinDivert |
| **Cygwin runtime** (`cygwin1.dll`) | `cygwin.com` (`COPYING`, `CYGWIN_LICENSE`) | **LGPL-3.0-or-later + Cygwin Linking Exception** | **Полностью совместима** | Включить текст LGPL-3.0 / GPL-3.0 + текст Cygwin Linking Exception + ссылку/предложение исходного кода соответствующей версии Cygwin |
| **sing-box** (`sing-box.exe`) | `SagerNet/sing-box` (`v1.14.6/LICENSE`) | **GPL-3.0-or-later + Additional Term (Section 7):** запрет на использование имени и подразумевание аффилиации без согласия (`no derivative work may use the name or imply association with this application without prior consent`) | **Совместима** с GPL-3.0 (именно GPL-3.0 для Reopen делает дистрибуцию юридически чистой) | Включить полный текст GPL-3.0, copyright nekohasekai, ссылку на исходники `SagerNet/sing-box` тега `v1.14.6`; не использовать название `sing-box` для продвижения/аффилиации; запускать отдельным неизменённым процессом |
| **Wintun** (`wintun.dll` `0.14.1`, **вшит** внутрь `sing-box.exe` через `sing-tun`) | `wintun.net`, `git.zx2c4.com/wintun` (`prebuilt-binaries-license.txt`, `COPYING`) | Исходники: **GPL-2.0-only**. Подписанный бинарник `wintun.dll`: **WireGuard LLC Prebuilt Binaries License** (проприетарная лицензия на распространение подписанного DLL) | **Условно совместима (см. юридическую заметку ниже!)** | Включить полный текст `prebuilt-binaries-license.txt`, copyright WireGuard LLC; не модифицировать/не извлекать DLL; использовать только через Permitted API `wintun.h` (что делает `sing-box`); не использовать бренды WireGuard/Wintun для рекламы/endorsement |
| **Tauri 2** | `tauri-apps/tauri` | **Dual: MIT OR Apache-2.0** | **Полностью совместима** (обе совместимы с GPL-3.0) | Включить тексты MIT / Apache-2.0 и notice Tauri |
| **React** | `facebook/react` (`LICENSE`) | **MIT License** | **Полностью совместима** | Включить текст MIT License и copyright Meta Platforms, Inc. |
| **lucide-react** | `lucide-icons/lucide` (`LICENSE`) | **ISC License** + **MIT License** (для иконок, производных от Feather Icons, Copyright Cole Bemis) | **Полностью совместима** | Включить оба текста (ISC для Lucide + MIT и список Feather-иконок из `LICENSE`) |
| **Шрифт Inter** | `rsms/inter` (`LICENSE.txt`) | **SIL Open Font License 1.1 (OFL-1.1)** | **Совместима** (агрегация/бандлинг шрифтов в приложении; файлы шрифта остаются под OFL-1.1) | Включить текст OFL-1.1 и copyright Rasmus Andersson; не продавать файлы шрифта отдельно; не менять файлы с сохранением Reserved Font Name |
| **Шрифт JetBrains Mono** | `JetBrains/JetBrainsMono` (`OFL.txt`) | **SIL Open Font License 1.1 (OFL-1.1)** | **Совместима** (аналогично Inter) | Включить текст OFL-1.1 и copyright JetBrains s.r.o. |
| **Rule-sets `.srs`** (`SagerNet/sing-geosite`, `SagerNet/sing-geoip`) | `SagerNet/sing-geosite`, `SagerNet/sing-geoip` | **«не проверено»** (требуется проверить `LICENSE` обоих репозиториев перед включением предскачанных `.srs` в установщик; исходный `v2fly/domain-list-community` — MIT, MaxMind GeoLite2 — CC BY-SA 4.0) | Требует проверки перед релизом | Уточнить лицензию и добавить атрибуцию (вкл. MaxMind/GeoLite2, если применимо) в `THIRD_PARTY_NOTICES.md` |

### 5.1 Юридические выводы для `docs/DECISIONS.md`

1. **Выбор `GPL-3.0-only` или `GPL-3.0-or-later` для Reopen — верный и полностью обоснованный:**
   - Совместим с MIT (`zapret2`, `React`, `Tauri`), Apache-2.0 (`Tauri` — совместима именно с GPL-3.0, но не с GPL-2.0!), ISC (`lucide-react`), LGPL-3.0 (`WinDivert`, `cygwin1.dll`), GPL-3.0+ (`sing-box`), OFL-1.1 (`Inter`, `JetBrains Mono`).
2. **Нюанс по `wintun.dll` (важно явно отразить в `DECISIONS.md`):**
   - Исходный код Wintun лицензирован под **GPL-2.0-only**, поэтому **категорически нельзя** компилировать или включать исходный код Wintun напрямую в GPL-3.0 код Reopen.
   - Официальный подписанный `wintun.dll` 0.14.1 (SHA-256 архива `wintun-0.14.1.zip`: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`) уже встроен внутри неизменённого официального `sing-box.exe` и распространяется WireGuard LLC по `prebuilt-binaries-license.txt`, прямо разрешающей дистрибуцию рядом с ПО, вызывающим его только через Permitted API (`wintun.h`).
   - Reopen запускает неизменённый `sing-box.exe` как отдельный дочерний процесс по границе IPC/JSON-конфига (агрегация по терминологии GPLv3). Тем не менее, строго формально наличие проприетарно-подписанного бинарника внутри GPL-3.0 бинарника `sing-box.exe` — это известная особенность самого upstream `SagerNet/sing-box` на Windows (вызванная политикой подписи драйверов Microsoft WHQL); Reopen наследует её «как есть» и честно документирует `prebuilt-binaries-license.txt` в `THIRD_PARTY_NOTICES.md`.
3. **Нюанс по `sing-box` Section 7 Additional Term:**
   - В интерфейсе, README и установщике Reopen не подразумевать официальной связи или одобрения со стороны SagerNet / sing-box; упоминать `sing-box` исключительно в разделе лицензий и технической документации как используемое внешнее ядро.
4. **Нюанс по `cygwin1.dll`:**
   - Поскольку Reopen распространяет `cygwin1.dll` (из `zapret-win-bundle`) вместе с `winws2.exe`, для строгого соблюдения LGPL-3.0 необходимо в `THIRD_PARTY_NOTICES.md` указать точную версию Cygwin из зафиксированного коммита `bol-van/zapret-win-bundle` и прямую ссылку на исходный код этой версии (или зеркало исходников в GitHub Releases проекта).

---

## 6. Сводка открытых вопросов и пунктов «не проверено»

1. **Совместная работа `winws2` (WinDivert) + `sing-box v1.14.6` (Wintun) на живой сети Windows** — **«не проверено»**. На этапе 6 проверить:
   - отсутствие петли и потерь при `--wf-raw-filter="ifIdx != <WINTUN_IFIDX> and ..."`;
   - сохранение работоспособности стратегий `winws2` (включая многопакетный Chrome/Kyber ClientHello) для трафика `direct`, прошедшего через `sing-box` TUN; если выявится деградация — перейти на План Б (`route_address` / FakeIP только для VPN-доменов в режиме «Только заблокированное»).
2. **Участие `endpoints[].type == "wireguard"` в группе `outbounds[].type == "urltest"`** в `sing-box v1.14.6` — **«не проверено»** (проверить через `sing-box check` на этапе 6).
3. **Точные лицензии репозиториев `.srs` rule-set** (`SagerNet/sing-geosite`, `SagerNet/sing-geoip`, атрибуция MaxMind GeoLite2) — **«не проверено»** (проверить перед включением предскачанных `.srs` в установщик).
4. **Стратегия измерения URL-пинга серверов** (Вариант 1: эфемерный probe-процесс `sing-box` с локальным SOCKS5 и `auth_user`-маршрутизацией vs Вариант 2: нативный gRPC `services[].type == "api"` в `sing-box 1.14`) — зафиксировать выбор в `docs/DECISIONS.md` (рекомендуется Вариант 1).
5. **Точный `User-Agent` перебор для подписок** (`v2rayNG/1.8.16` → `ClashMetaForAndroid/2.11.0` → `SFI/1.14.6` → `Reopen/1.0`) — зафиксировать в `docs/DECISIONS.md` и покрыть тестами на фикстурах Marzban/Remnawave.

---

## 7. Источники

- `SagerNet/sing-box` Releases API и тег `v1.14.6`: https://github.com/SagerNet/sing-box/releases/tag/v1.14.6
- `sing-box` официальная документация (`v1.14.6`): https://sing-box.sagernet.org/ (`migration.md`, `deprecated.md`, `configuration/inbound/tun.md`, `configuration/dns/`, `configuration/route/`, `configuration/rule-set/`, `configuration/shared/http-client.md`, `configuration/shared/dial.md`, `configuration/shared/tls.md`, `configuration/shared/v2ray-transport.md`, `configuration/outbound/`, `configuration/endpoint/wireguard.md`, `configuration/service/api.md`, `configuration/experimental/cache-file.md`)
- `SagerNet/sing-tun` (встраивание `wintun.dll` 0.14.1): https://github.com/SagerNet/sing-tun/tree/adc31e26d330/internal/wintun
- `SagerNet/sing-geosite` (`rule-set` branch): https://github.com/SagerNet/sing-geosite/tree/rule-set
- `SagerNet/sing-geoip` (`rule-set` branch): https://github.com/SagerNet/sing-geoip/tree/rule-set
- `runetfreedom/russia-v2ray-rules-dat`: https://github.com/runetfreedom/russia-v2ray-rules-dat
- `bol-van/zapret2` (`docs/manual.en.md`, `docs/LICENSE.txt`): https://github.com/bol-van/zapret2
- `bol-van/zapret` (`docs/LICENSE.txt`) и `bol-van/zapret-win-bundle`: https://github.com/bol-van/zapret , https://github.com/bol-van/zapret-win-bundle
- `basil00/WinDivert` (`LICENSE`): https://github.com/basil00/WinDivert
- `WireGuard/wintun` (`wintun.net`, `prebuilt-binaries-license.txt`): https://www.wintun.net/ , https://git.zx2c4.com/wintun/plain/prebuilt-binaries-license.txt
- Cygwin Licensing: https://cygwin.com/licensing.html
- `Gozargah/Marzban` (`app/routers/subscription.py`): https://github.com/Gozargah/Marzban/blob/master/app/routers/subscription.py
- Remnawave Docs (Subscription Response Rules): https://docs.rw/
- Hysteria 2 URI Scheme: https://v2.hysteria.network/docs/developers/URI-Scheme/
- Shadowsocks SIP002 / SIP022: https://shadowsocks.org/doc/sip002.html
- Happ Proxy Docs (`happ://crypt`): https://www.happ.su/
- Лицензии UI-стека: `tauri-apps/tauri`, `facebook/react`, `lucide-icons/lucide`, `rsms/inter`, `JetBrains/JetBrainsMono`
