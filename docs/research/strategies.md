# Reopen — `winws2` Strategy Catalog, Scanner Isolation & Argument Allowlist Research

> **Status:** Research specification (source of truth for `crates/reopen-core`, `crates/reopen-service`, `catalogs/strategies.json`, and `resources/checksums.json`)
> **Local Reference Installation:** `C:\zapret` (`bol-van/zapret-win-bundle`, `winws2.exe` `v1.0.8`, commit `93fbe9af8110107f44b70dba1ee956a0902f65b6`, `NFQWS2_COMPAT_VER=6`)
> **Verified Live Testbed:** Vietnam (VN) ISP blocking Steam (`store.steampowered.com`, `steamcommunity.com`) via DNS spoofing/NXDOMAIN + TLS SNI DPI; confirmed bypass via public IPv4+IPv6 DNS + `multisplit:pos=1,midsld` (`C:\zapret\STEAM_ON.cmd`, `C:\zapret\blockcheck\blockcheck2.log`).

---

## Table of Contents

1. [`winws2.exe` CLI Syntax & Lua Initialization Requirements](#1-winws2exe-cli-syntax--lua-initialization-requirements)
2. [Curated Structured Strategy Catalog (45 Strategies, Tiers 0–3)](#2-curated-structured-strategy-catalog-45-strategies-tiers-03)
3. [Parallel Test Isolation via WinDivert IP Filters](#3-parallel-test-isolation-via-windivert-ip-filters)
4. [Standard vs. Chrome/Kyber (ML-KEM-768) ClientHello Testing](#4-standard-vs-chromekyber-ml-kem-768-clienthello-testing)
5. [Strict Argument Allowlist Specification for `reopen-service`](#5-strict-argument-allowlist-specification-for-reopen-service)
6. [Local `C:\zapret\zapret-winws` File Manifest, SHA256 Hashes & Licenses](#6-local-czapretzapret-winws-file-manifest-sha256-hashes--licenses)

---

## 1. `winws2.exe` CLI Syntax & Lua Initialization Requirements

All flags, value formats, protocol names, payload types, and Lua functions below were extracted directly from `C:\zapret\zapret-winws\winws2.exe` (`v1.0.8`, commit `93fbe9af8110107f44b70dba1ee956a0902f65b6`), `C:\zapret\zapret-winws\lua\zapret-lib.lua`, `C:\zapret\zapret-winws\lua\zapret-antidpi.lua`, `C:\zapret\zapret-winws\preset2_example.cmd`, `C:\zapret\STEAM_ON.cmd`, and `C:\zapret\blockcheck\zapret2\blockcheck2.sh`.

### 1.1 Architecture & Lifecycle

`winws2.exe` (Windows port of `nfqws2` from `bol-van/zapret2`) is split into two layers:
1. **C engine + WinDivert layer (`winws2.exe` + `WinDivert.dll` + `WinDivert64.sys` + `cygwin1.dll`)**: Installs kernel-mode WinDivert packet filters, runs conntrack (`--ctrack-*`), performs L7 protocol detection & multi-packet reassembly (`tls_client_hello`, `quic_initial`), evaluates profiles/hostlists/ipsets, and dispatches matched packets into an embedded LuaJIT/Lua VM.
2. **Lua desync libraries (`lua\*.lua`)**: Loaded at startup via `--lua-init=@<path>`. All DPI evasion logic (`multisplit`, `multidisorder`, `fake`, `fakedsplit`, `hostfakesplit`, `oob`, `syndata`, `tcpseg`, `wssize`, `http_*`, `send`, `pktmod`, `drop`, etc.) is implemented in Lua.

### 1.2 Mandatory Lua Initialization Order

`--lua-init` flags execute **strictly in command-line order**. `zapret-lib.lua` checks `NFQWS2_COMPAT_VER == 6` (`NFQWS2_COMPAT_VER_REQUIRED=6`) and defines helper primitives (`apply_fooling`, `rawsend_payload_segmented`, `resolve_multi_pos`, `tls_mod_shim`, etc.) that `zapret-antidpi.lua` depends on:

```text
--lua-init=@"<INSTALL_DIR>\winws2\lua\zapret-lib.lua"
--lua-init=@"<INSTALL_DIR>\winws2\lua\zapret-antidpi.lua"
```

Optional additional initializers (observed in `C:\zapret`):
- `--lua-init=@"<INSTALL_DIR>\winws2\lua\zapret-auto.lua"` — only needed if using dynamic orchestrators (`circular`, `condition`, `repeater`, `stopif`; e.g., `preset2_wireguard.cmd`). **Not required** for Reopen's scanner or static production profiles.
- `--lua-init="fake_default_tls = tls_mod(fake_default_tls,'rnd,rndsni')"` — used in `preset2_example.cmd` line 4 to randomize the global `fake_default_tls` blob once at startup (also used in `23-seqovl.sh` line 47 with `'rnd'`).
- `--lua-init="timer_set('exit_guard',function(name,data) io.stderr:write('exit_guard\n'); os.exit(3000); end,20000,true)"` — used in `blockcheck2.sh` line 76 as a 20-second watchdog for orphaned test processes. In Reopen, prefer Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) rather than inline Lua timers (see Section 5).

> **Important Security Note:** Because `--lua-init=<lua_text>` executes arbitrary Lua code with the privileges of `winws2.exe` (LocalSystem under `ReopenService`), **Reopen must NEVER accept arbitrary `--lua-init` text or arbitrary Lua file paths over IPC or from untrusted catalogs.** See Section 5 for the exact confinement model.

### 1.3 Complete Relevant CLI Flag Reference

#### Global / Engine Control Flags
| Flag | Syntax | Meaning / Notes |
|---|---|---|
| `--version` | `--version` | Print `github version v1.0.8 (93fbe9af...) lua_compat_ver 6` and exit. |
| `--dry-run` | `--dry-run` | Validate all CLI args, Lua init, hostlists, and blobs; exit 0 without opening WinDivert. **Ideal pre-flight check in `reopen-service`!** |
| `--debug` | `--debug=0\|1\|syslog\|@<file>` | Verbose diagnostic logging (default `0`). Avoid `@<file>` in allowlist unless pinned to service log dir. |
| `--ctrack-timeouts` | `--ctrack-timeouts=S:E:F[:U]` | Conntrack timeouts (SYN:ESTABLISHED:FIN[:UDP] seconds). |
| `--reasm-disable` | `--reasm-disable=[type[,type]]` | Disable reassembly (`tls_client_hello`, `quic_initial`). **Keep reassembly enabled** for Kyber/ML-KEM multi-segment ClientHello! |
| `--ipcache-lifetime` | `--ipcache-lifetime=<int>` | Seconds to cache hop count / hostname (0 = infinite). |
| `--ipcache-hostname` | `--ipcache-hostname=[0\|1]` | Enable IP→hostname caching (useful if secondary protocols share an IP). |

#### Kernel-Mode WinDivert Filter Flags (Global — apply to the single WinDivert handle)
| Flag | Syntax | Meaning / Notes |
|---|---|---|
| `--wf-l3` | `--wf-l3=ipv4[,ipv6]` | L3 protocol filter. Omit or pass `ipv4,ipv6` for dual-stack. |
| `--wf-tcp-out` | `--wf-tcp-out=[~]p1[-p2][,...]` | Capture outgoing TCP packets by destination port (plus matching incoming `SYN,ACK` automatically for conntrack/autottl). |
| `--wf-tcp-in` | `--wf-tcp-in=[~]p1[-p2][,...]` | Capture incoming TCP packets by source port (needed when strategies inspect/modify incoming packets, e.g. `oob` with `--in-range=-s1` or `wsize` on `SYN,ACK`). |
| `--wf-udp-out` | `--wf-udp-out=[~]p1[-p2][,...]` | Capture outgoing UDP packets by destination port (e.g., `443` for QUIC). |
| `--wf-udp-in` | `--wf-udp-in=[~]p1[-p2][,...]` | Capture incoming UDP packets by source port. |
| `--wf-tcp-empty` | `--wf-tcp-empty=0\|1` | Capture empty TCP packets without SYN/RST/FIN (default `0`). Required (`1`) by `blockcheck2.sh` for empty-ACK `pktmod` and `oob`. |
| `--wf-raw-part` | `--wf-raw-part=<expr>\|@<file>` | Partial raw WinDivert filter **OR-combined** with `--wf-tcp-*`/`--wf-udp-*`. Multiple allowed. Used for kernel-mode pre-filtering of QUIC Initial, Discord media, STUN, WireGuard (`C:\zapret\zapret-winws\windivert.filter\*.txt`). |
| `--wf-raw-filter` | `--wf-raw-filter=<expr>\|@<file>` | Partial raw WinDivert filter **AND-combined** with the entire filter. **Only one allowed.** Used by `blockcheck2.sh` to restrict a test instance to specific target IPv4/IPv6 addresses! |
| `--wf-raw` | `--wf-raw=<expr>\|@<file>` | Full raw WinDivert filter; **replaces** `--wf-tcp-*`, `--wf-udp-*`, `--wf-raw-part`. |
| `--wf-filter-lan` | `--wf-filter-lan=0\|1` | Exclude RFC1918/link-local/non-global IPs in WinDivert filter (default `1`). |
| `--wf-filter-loopback` | `--wf-filter-loopback=0\|1` | Exclude loopback (`127.0.0.0/8`, `::1`) (default `1`). |
| `--wf-priority` | `--wf-priority=<int>` | WinDivert handle priority `-30000..30000` (default `0`). `blockcheck2.sh` uses `2000`. |
| `--wf-dup-check` | `--wf-dup-check=0\|1` | Prevent duplicate `winws2` instances with identical WF filter (default `1`). |
| `--wf-iface` | `--wf-iface=<int>[.<int>]` | Restrict WinDivert capture to specific Windows interface/subinterface index. |
| `--wf-save` | `--wf-save=<file>` | Dump compiled WinDivert filter string to file and exit (useful for debugging/unit tests; **disallowed in production IPC**). |

#### Desync Engine Data Flags (Global)
| Flag | Syntax | Meaning / Notes |
|---|---|---|
| `--blob` | `--blob=<name>:[+ofs]@<file>\|0x<HEX>` | Load binary file or hex literal into Lua global `<name>`. Built-in globals always defined in C: `fake_default_tls`, `fake_default_http`, `fake_default_quic`. |
| `--lua-init` | `--lua-init=@<file>\|<lua_text>` | Load Lua script or snippet (order preserved; gzipped files supported). |

#### Multi-Profile & Per-Profile Filter Flags
`winws2.exe` evaluates profiles sequentially separated by `--new[=<name>]`. **First matching profile wins** for a connection/packet!
- `--new[=<name>]`: Starts a new strategy profile. Every flag below resets per profile:
  - `--filter-l3=ipv4|ipv6`
  - `--filter-tcp=[~]port1[-port2]|*` (setting `--filter-tcp` without `--filter-udp` denies UDP for this profile)
  - `--filter-udp=[~]port1[-port2]|*` (setting `--filter-udp` without `--filter-tcp` denies TCP for this profile)
  - `--filter-l7=<proto>[,<proto>]` — Valid L7 protocol names compiled into `winws2.exe`:
    `http`, `tls`, `dtls`, `quic`, `wireguard`, `dht`, `discord`, `stun`, `xmpp`, `dns`, `mtproto`, `bt`, `utp_bt`, `unknown`
  - `--hostlist=<file>` — One domain per line; subdomains match automatically (e.g., `steampowered.com` matches `store.steampowered.com`). Gzip supported. Multiple `--hostlist` flags allowed per profile.
  - `--hostlist-domains=<d1,d2,...>` — Inline comma-separated domain list.
  - `--hostlist-exclude=<file>` / `--hostlist-exclude-domains=<d1,d2,...>` — Exclusions (critical for excluding VPN server domains or LAN/RU-direct domains!).
  - `--ipset=<file>` / `--ipset-ip=<cidr,...>` / `--ipset-exclude=<file>` / `--ipset-exclude-ip=<cidr,...>` — IPv4/IPv6 CIDR inclusion/exclusion (useful to exclude active VPN server IPs when Bypass + VPN run together!).

#### Lua Packet Pass Mode & Action Flags (Per-Profile, Positional!)
`--payload`, `--out-range`, and `--in-range` are **sticky positional modifiers** that apply to all **subsequent** `--lua-desync=` actions within the same profile until overridden by another `--payload`/`--out-range`/`--in-range` or `--new`!
- `--payload=<type>[,<type>]` (supports `~` prefix for negation in Lua `payload_match_filter`):
  - Exact valid C-side payload types extracted from `winws2.exe`:
    `all`, `known`, `empty`, `unknown`, `icmp`, `http_req`, `http_reply`, `tls_client_hello`, `tls_server_hello`, `dtls_client_hello`, `dtls_server_hello`, `quic_initial`, `wireguard_initiation`, `wireguard_response`, `wireguard_cookie`, `wireguard_keepalive`, `wireguard_data`, `dht`, `discord_ip_discovery`, `stun`, `xmpp_stream`, `xmpp_starttls`, `xmpp_proceed`, `xmpp_features`, `dns_query`, `dns_response`, `mtproto_initial`, `bt_handshake`, `utp_bt_handshake`
- `--out-range=<spec>` / `--in-range=<spec>`:
  - Grammar: `[<from_mode><from_int>](-|<)<to_mode><to_int>` OR `<mode>[<int>]` (e.g., `a`, `x`, `-d10`, `-s1`, `s1<d1`, `<s1`, `n1-n5`).
  - Delimiter: `-` = inclusive upper bound (`<=`), `<` = exclusive upper bound (`<`).
  - Modes (`zapret-lib.lua` lines 285–306):
    - `n` — packet counter (`pcounter`)
    - `d` — data packet counter (`pdcounter`, non-empty payload packets; `-d10` = first 10 outgoing data packets)
    - `b` — byte counter (`pbcounter`)
    - `s` — TCP relative sequence number (`rseq`; `0` = SYN, `1` = first byte after SYN; `-s1` = up to seq 1, `s1<d1` = empty ACK after SYN before first data packet, `<s1` = SYN packet only)
    - `p` — TCP data-position relative sequence (`pos`)
    - `x` — never match
    - `a` — always match
- `--lua-desync=<func>[:k1[=v1][:k2[=v2]...]]`:
  - Invokes Lua function `<func>(ctx, desync)` with `desync.arg[k] = v` (bare `:flag` sets `desync.arg.flag = ""`, which is truthy in Lua!).
  - Prefix substitution in `apply_arg_prefix` (`zapret-lib.lua` lines 152–170): `#blob` resolves to byte length of `blob`, `%var` resolves to value of `var`.

### 1.4 Supported `zapret-antidpi.lua` Functions & Parameters

All 17 desync functions in `C:\zapret\zapret-winws\lua\zapret-antidpi.lua`:

| Function | Protocols | Purpose | Key Function-Specific Args |
|---|---|---|---|
| `multisplit` | TCP | Split payload at 1+ positions, send segments in order, drop original (unless `nodrop`). | `pos`, `seqovl` (int), `seqovl_pattern`, `blob`, `optional`, `nodrop` |
| `multidisorder` | TCP | Split payload at 1+ positions, send segments in **reverse** order (reasm-aware). | `pos`, `seqovl` (posmarker < first split), `seqovl_pattern`, `blob`, `optional`, `nodrop` |
| `multidisorder_legacy` | TCP | `nfqws1`-identical per-packet reverse split (differs on multi-segment ClientHello). | `pos`, `seqovl`, `seqovl_pattern`, `optional` |
| `fake` | TCP, UDP | Send decoy packet(s) before the original packet passes through. | `blob` (required), `optional`, `tls_mod` |
| `fakedsplit` | TCP | 2-way split surrounded by up to 4 fake segments (`fake1`, `real1`, `fake2`, `fake3`, `real2`, `fake4`); fooling/repeats apply **only to fakes**. | `pos`, `pattern`, `nofake1..4`, `seqovl`, `seqovl_pattern`, `blob`, `optional`, `nodrop` |
| `fakeddisorder` | TCP | Reverse-order `fakedsplit` (sends part 2 + fakes, then part 1 + fakes). | Same as `fakedsplit` (`seqovl` is posmarker) |
| `hostfakesplit` | TCP | Isolates `host..endhost-1` range, brackets real host with fake randomized hostnames; fooling/repeats apply **only to fakes**. | `host` (template), `midhost` (posmarker), `nofake1`, `nofake2`, `disorder_after[=pos]`, `blob`, `optional`, `nodrop` |
| `tcpseg` | TCP | Sends a specific `[start, end]` byte slice of payload (used with `drop` for full-payload `seqovl`, or repeated prefix segments). | `pos` (2 markers required), `seqovl`, `seqovl_pattern`, `blob`, `optional` |
| `oob` | TCP | Inserts 1 urgent (`TH_URG`) OOB byte into first data packet, adjusting SYN/data `th_seq` (-1) and incoming `th_ack` (+1). Requires `--in-range=-s1` and conntrack from SYN! | `urp` (`b`\|`e`\|posmarker, default `0`), `char`, `byte` |
| `syndata` | TCP | Attaches fake payload to outgoing `SYN` packet (`16` zero bytes default, or `blob` + `tls_mod`). | `blob`, `tls_mod` |
| `wssize` | TCP | Rewrites outgoing TCP window size & window scale until first data packet (forces server to fragment TLS 1.2 ServerHello/Certificate!). | `wsize`, `scale`, `forced_cutoff` |
| `wsize` | TCP | Rewrites incoming `SYN,ACK` window size/scale (server-side / bidirectional). | `wsize`, `scale` |
| `http_hostcase` | TCP/HTTP | Replaces `Host:` header spelling (default `host`). | `spell` (exact 4 chars, e.g., `hoSt`) |
| `http_domcase` | TCP/HTTP | Alternating-case host value (`eXaMpLe.CoM`). | (standard `dir` only) |
| `http_methodeol` | TCP/HTTP | Prepends `\r\n` before HTTP request line, trimming 2 chars from `User-Agent` to keep length equal. | (standard `dir` only) |
| `http_unixeol` | TCP/HTTP | Converts `\r\n` to `\n`, padding `User-Agent` with spaces to preserve byte length. | (standard `dir` only) |
| `send` | Any | Sends modified copy of current packet (used for IP fragmentation `send:ipfrag`, duplicate SYN with `tcp_md5`, or IPv6 ext header injection). | `delay=<msec>` + standard fooling/ipfrag/rawsend |
| `pktmod` | Any | Modifies current packet in-place (`VERDICT_MODIFY`, e.g., drop empty ACK via `ip_ttl=1`). | standard fooling/ip_id |
| `drop` | Any | Drops current packet (`VERDICT_DROP`). | `dir`, `payload` |
| `rst` | TCP | Injects fake `RST` (or `RST,ACK` with `rstack`) with fooling. | `rstack` + standard fooling |
| `synack` / `synack_split` | TCP | Sends fake `SYN,ACK` on `SYN` / splits incoming `SYN,ACK`. | `mode=syn\|synack\|acksyn` |
| `tls_client_hello_clone` | TCP/TLS | Clones live ClientHello into `desync.<blob>` with modified/deleted SNI. | `blob`, `fallback`, `sni_snt`, `sni_snt_new`, `sni_del_ext`, `sni_del`, `sni_first`, `sni_last` |
| `udplen` / `dht_dn` | UDP | Adjusts UDP payload length / tampers BitTorrent DHT prefix. | `min`, `max`, `increment`, `pattern`, `pattern_offset` / `dn` |

**Standard Parameters Shared Across Desync Functions (`zapret-lib.lua` & `zapret-antidpi.lua`):**
- **Position markers (`pos`, `midhost`, `urp`, `seqovl` in disorder):**
  - Integers: `N` (0-based from start, e.g. `1`, `2`, `10`, `1220`) or `-N` (from end, e.g. `-1`).
  - Named markers (with optional `±N` offset): `abs`, `method` (HTTP), `host`, `endhost`, `sld`, `midsld`, `endsld`, `extlen` (TLS), `sniext` (TLS).
  - Comma-separated lists for `multisplit` / `multidisorder` (e.g., `1,midsld`, `1,midsld,1220`, `1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1`).
- **Fooling parameters (`apply_fooling`):**
  - TTL / Hop Limit: `ip_ttl=0..255`, `ip6_ttl=0..255`, `ip_autottl=delta,min-max` (e.g. `-2,3-20`), `ip6_autottl=delta,min-max`.
  - TCP fooling: `badsum` (corrupt L4 checksum), `tcp_seq=<signed_int>` (e.g. `-3000`, `-10000`, `1000000`), `tcp_ack=<signed_int>` (e.g. `-66000`), `tcp_ts=<signed_int>` (e.g. `-1000`; **requires Windows TCP timestamps enabled** via `netsh interface tcp set global timestamps=enabled`!), `tcp_ts_up`, `tcp_md5[=<32-hex-chars>]`, `tcp_nop_del`, `tcp_flags_set=<FIN|SYN|RST|PSH|PUSH|ACK|URG|ECE|CWR,...>`, `tcp_flags_unset=<...>`.
  - IPv6 extension headers: `ip6_hopbyhop[=hex]`, `ip6_hopbyhop2[=hex]`, `ip6_destopt[=hex]`, `ip6_destopt2[=hex]`, `ip6_routing[=hex]`, `ip6_ah[=hex]`.
- **TLS fake modifiers (`tls_mod`):** Comma-separated subset of `rnd`, `rndsni`, `dupsid`, `padencap`, `sni=<hostname>`, `none`.
- **Rawsend / IP ID / IP Frag:** `repeats=<1..N>`, `ip_id=seq|rnd|zero|none`, `ip_id_conn`, `ipfrag[=ipfrag2]`, `ipfrag_disorder`, `ipfrag_pos_tcp=<mult8>`, `ipfrag_pos_udp=<mult8>`, `ipfrag_pos=<mult8>`, `ipfrag_next=<0..255>`.

### 1.5 IPv4 + IPv6 Dual-Stack Handling

1. **Global Capture:** Omit `--wf-l3` (or pass `--wf-l3=ipv4,ipv6`) in production so a single `winws2.exe` process intercepts both IPv4 and IPv6 connections. During scanning, test IPv4 and IPv6 separately or together depending on resolved A/AAAA records (`--wf-l3=ipv4` / `--wf-l3=ipv6` / `--wf-l3=ipv4,ipv6`).
2. **Symmetric TTL/AutoTTL Args:** `apply_fooling` applies `ip_ttl` / `ip_autottl` *only* when `dis.ip` is present (IPv4) and `ip6_ttl` / `ip6_autottl` *only* when `dis.ip6` is present (IPv6). Therefore, **every Tier 3 TTL/autottl strategy in Reopen MUST specify both `ip_*` and `ip6_*` pairs** (as done in `preset2_example.cmd`: `ip_autottl=-2,3-20:ip6_autottl=-2,3-20`), otherwise IPv6 traffic will send fakes with full OS Hop Limit!
3. **Graceful Family No-ops:** `ip_id` is silently ignored on IPv6 (`if dis.ip then`), and `ip6_hopbyhop`/`ip6_destopt` are silently ignored on IPv4 (`if dis.ip6 then`).
4. **WinDivert Partial Filters & IPv6:**
   - `windivert_part.quic_initial_ietf.txt`, `windivert_part.stun.txt`, `windivert_part.wireguard.txt`: Family-agnostic (`outbound and udp.Payload...`) — work for **both IPv4 and IPv6**.
   - `windivert_part.discord_media.txt`: Starts with `outbound and ip and ...` — **IPv4 only** (matches Discord's IPv4 UDP IP Discovery protocol).
5. **Windows IPv6 Fragmentation Caveat (`zapret-lib.lua` line 1490):** Windows may refuse to send the second IPv6 fragment if its Next Header is `60` (`destopt`). For standard QUIC UDP IP fragmentation (`ipfrag_pos_udp=8`), Next Header is `17` (UDP), which Windows transmits normally.

---

## 2. Curated Structured Strategy Catalog (45 Strategies, Tiers 0–3)

### 2.1 Why Curate Instead of Exhaustive `blockcheck2`?

Empirical evidence from `C:\zapret\blockcheck\blockcheck2.log` on this machine (VN ISP, `store.steampowered.com` TLS 1.2 IPv4 only):
- `blockcheck2` ran for ~15 minutes on just 1 of 4 protocol checks and logged **156+ passing variations** across `15-misc.sh` (1/2), `17-oob.sh` (4/4), `20-multi.sh` (11/18), `23-seqovl.sh` (13/16), `24-syndata.sh` (3/12), `25-fake.sh` (2/215), `35-hostfake.sh` (109/180), and `55-fake-faked.sh` (11/18).
- Tier 0 `multisplit:pos=1,midsld` worked immediately, making hundreds of subsequent TTL/fake/hostfake tests completely unnecessary.
- In Reopen's scanner, strategies are evaluated in strict **ascending invasiveness order** (`tier 0 → 1 → 2 → 3`), with **early stopping** after finding the least-invasive working strategy (fast scan) or top 3 candidates (deep scan).

### 2.2 Structured JSON Schema (No Raw Command Strings)

In `catalogs/strategies.json`, every strategy is stored as structured fields so `reopen-service` compiles and validates every argument programmatically:

```json
{
  "id": "tls-t0-multisplit-1-midsld",
  "protocol": "tls",
  "invasiveness": 0,
  "rank": 1,
  "requires_tcp_timestamps": false,
  "requires_incoming": false,
  "requires_empty_tcp": false,
  "init_preset": null,
  "blobs": [],
  "wf_parts": [],
  "filter_l7": ["tls"],
  "default_ports": [443],
  "steps": [
    {
      "payload": ["tls_client_hello"],
      "out_range": "-d10",
      "in_range": null,
      "actions": [
        {
          "func": "multisplit",
          "params": { "pos": "1,midsld" }
        }
      ]
    }
  ],
  "notes": "Confirmed live on VN Steam (STEAM_ON.cmd, blockcheck2.log). Splits at byte 1 and mid-SLD."
}
```

Field meanings:
- `protocol`: `"tls" | "http" | "quic" | "udp-discord" | "stun"`
- `invasiveness`: `0` (pure split/disorder/HTTP case), `1` (seqovl/oob/syndata/wssize), `2` (fake/fakedsplit/hostfakesplit without TTL or MD5), `3` (fake with `autottl`/`ttl`/`tcp_md5`, multi-stage `fake+split`, QUIC/UDP fakes & fragmentation).
- `rank`: Evaluation order within `(protocol, invasiveness)` based on real-world hit rate across RU (TSPU) and VN ISPs.
- `requires_tcp_timestamps`: If `true`, skip unless Windows global TCP timestamps are enabled (or enable only when deep-scanning with user/service consent).
- `requires_incoming`: If `true`, production & scanner WinDivert filter must include `--wf-tcp-in=<port>` (needed for `oob` and `wsize`).
- `requires_empty_tcp`: If `true`, add `--wf-tcp-empty=1`.
- `init_preset`: Optional enum (`null | "randomize_default_tls"`) mapped inside `reopen-service` to an immutable constant `--lua-init` expression (never raw user/catalog Lua!).
- `blobs`: Optional list of named built-in file blob IDs (e.g., `"quic_google"` → `<INSTALL_DIR>\winws2\files\quic_initial_www_google_com.bin`).
- `wf_parts`: Optional list of named built-in WinDivert partial filter IDs (`"quic_initial_ietf" | "discord_media" | "stun"`).

### 2.3 Tier 0 — Pure Split / Multisplit / Disorder / Basic HTTP (12 Strategies)

*Zero fake packets, zero TTL dependence, zero broken checksums, zero sequence overlap. Safe for almost all servers and middleboxes.*

| # | Strategy ID | Proto | Structured `steps` (Compact View) | Source & Notes |
|---|---|---|---|---|
| 1 | `tls-t0-multisplit-1-midsld` | `tls` | `payload=tls_client_hello`, `out=-d10` → `multisplit(pos="1,midsld")` | **Confirmed live on VN Steam** (`STEAM_ON.cmd`, `blockcheck2.log`). Splits TLS record header (`1`) + SNI SLD (`midsld`). |
| 2 | `tls-t0-multisplit-midsld` | `tls` | `payload=tls_client_hello`, `out=-d10` → `multisplit(pos="midsld")` | `20-multi.sh`. Single clean split inside SNI second-level domain. |
| 3 | `tls-t0-multisplit-2` | `tls` | `payload=tls_client_hello`, `out=-d10` → `multisplit(pos="2")` | **Confirmed on VN Steam** (`blockcheck2.log`). Splits TLS record header after `16 03`; works even if SNI marker is absent. |
| 4 | `tls-t0-multisplit-1-midsld-1220` | `tls` | `payload=tls_client_hello`, `out=-d10` → `multisplit(pos="1,midsld,1220")` | **Confirmed on VN Steam** (`20-multi.sh`). Tailored for large Chrome/Kyber ML-KEM ClientHello (>1460 B). |
| 5 | `tls-t0-multisplit-sni-fine` | `tls` | `payload=tls_client_hello`, `out=-d10` → `multisplit(pos="1,sniext+1,host+1,midsld-2,midsld,midsld+2,endhost-1")` | **Confirmed on VN Steam** (`20-multi.sh`). Aggressive 7-point SNI slicing for stateful DPIs with small reassembly buffers. |
| 6 | `tls-t0-multidisorder-1-midsld` | `tls` | `payload=tls_client_hello`, `out=-d10` → `multidisorder(pos="1,midsld")` | `20-multi.sh`. Reverse-order split at byte 1 and `midsld`; defeats in-order DPI stream trackers. |
| 7 | `tls-t0-multidisorder-midsld` | `tls` | `payload=tls_client_hello`, `out=-d10` → `multidisorder(pos="midsld")` | `20-multi.sh`, `preset2_example.cmd`. Minimal 2-packet reverse-order split across SNI. |
| 8 | `tls-t0-multidisorder-2` | `tls` | `payload=tls_client_hello`, `out=-d10` → `multidisorder(pos="2")` | **Confirmed on VN Steam** (`blockcheck2.log`). Reverse split inside TLS record header. |
| 9 | `tls-t0-multidisorder-1-midsld-1220` | `tls` | `payload=tls_client_hello`, `out=-d10` → `multidisorder(pos="1,midsld,1220")` | `20-multi.sh`. Kyber/ML-KEM multi-segment reverse disorder. |
| 10 | `http-t0-hostcase` | `http` | `payload=http_req`, `out=-d10` → `http_hostcase()` | `10-http-basic.sh`. Rewrites `Host:` → `host:` (RFC-compliant, zero packet splitting). |
| 11 | `http-t0-methodeol` | `http` | `payload=http_req`, `out=-d10` → `http_methodeol()` | `10-http-basic.sh`. Prepends `\r\n` before HTTP method (RFC 9112 tolerant). |
| 12 | `http-t0-multisplit-method-midsld` | `http` | `payload=http_req`, `out=-d10` → `multisplit(pos="method+2,midsld")` | `20-multi.sh`. Splits both HTTP verb (`GE`/`T`) and `Host` SLD. |

### 2.4 Tier 1 — OOB / Seqovl / Split+Seqovl / Syndata / Window Resize (10 Strategies)

*No fake decoy floods and no hop-count TTL tuning; exploits TCP stream reassembly edge cases (`seqovl`), TCP Urgent (`oob`), SYN payload (`syndata`), or small receive window (`wssize` for TLS 1.2 ServerHello).*

| # | Strategy ID | Proto | Flags / Requirements | Structured `steps` (Compact View) | Source & Notes |
|---|---|---|---|---|---|
| 13 | `tls-t1-multisplit-seqovl-1` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `multisplit(pos="10,midsld", seqovl="1")` | **Confirmed on VN Steam** (`23-seqovl.sh`). 1-byte zero sequence overlap on first segment. |
| 14 | `tls-t1-multisplit-seqovl-tls` | `tls` | `init_preset="randomize_default_tls"` | `payload=tls_client_hello`, `out=-d10` → `multisplit(pos="10,midsld", seqovl="#fake_default_tls", seqovl_pattern="fake_default_tls")` | **Confirmed on VN Steam** (`23-seqovl.sh`). Prepends full fake TLS ClientHello before sequence offset 0; server trims bytes < ISN+1, DPI parses fake SNI. |
| 15 | `tls-t1-multidisorder-seqovl-midsld` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `multidisorder(pos="midsld", seqovl="midsld-1")` | `23-seqovl.sh`. Reverse disorder with overlapping prefix before `midsld`. |
| 16 | `tls-t1-multidisorder-seqovl-tls` | `tls` | `init_preset="randomize_default_tls"` | `payload=tls_client_hello`, `out=-d10` → `multidisorder(pos="2,midsld", seqovl="1", seqovl_pattern="fake_default_tls")` | `23-seqovl.sh`. Disorder + TLS-pattern 1-byte overlap. |
| 17 | `tls-t1-tcpseg-seqovl-drop` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `tcpseg(pos="0,-1", seqovl="1")` + `drop()` | **Confirmed on VN Steam** (`23-seqovl.sh`, `custom/list_https_tls13.txt`). Single re-emitted segment shifted back 1 byte with zero overlap. |
| 18 | `tls-t1-oob-midsld` | `tls` | `requires_incoming=true`, `requires_empty_tcp=true` | `in=-s1`, `out=-d10` → `oob(urp="midsld")` | **Confirmed on VN Steam** (`17-oob.sh`). Injects 1 TCP URG byte at `midsld`; server discards OOB byte, DPI sees corrupted SNI. Note: some firewalls strip/block `TH_URG`. |
| 19 | `tls-t1-oob-0` | `tls` | `requires_incoming=true`, `requires_empty_tcp=true` | `in=-s1`, `out=-d10` → `oob(urp="0")` | **Confirmed on VN Steam** (`17-oob.sh`). Injects OOB byte at payload offset 0 (`urp=0`). |
| 20 | `tls-t1-syndata-multisplit` | `tls` | — | Step 1 (`out=-d10`): `syndata()`; Step 2 (`payload=tls_client_hello`, `out=-d10`): `multisplit(pos="1,midsld")` | **Confirmed on VN Steam** (`24-syndata.sh`). Sends 16 zero bytes in TCP `SYN` + splits ClientHello. Note: some strict middleboxes drop SYN-with-data. |
| 21 | `tls-t1-wssize-multisplit` | `tls` | — | Step 1 (`out=-d10`): `wssize(wsize="1", scale="6")`; Step 2 (`payload=tls_client_hello`, `out=-d10`): `multisplit(pos="1,midsld")` | `20-multi.sh` TLS 1.2 fallback. Forces server to fragment TLS 1.2 Certificate packet so DPI cannot read CN/SAN in ServerHello reply! |
| 22 | `http-t1-multisplit-seqovl` | `http` | — | `payload=http_req`, `out=-d10` → `multisplit(pos="method+2,midsld", seqovl="1")` | `23-seqovl.sh`. HTTP split + 1-byte seq overlap. |

### 2.5 Tier 2 — Fake Without TTL Tricks or MD5 (11 Strategies)

*Injects decoy packets rejected by the destination TCP stack via invalid sequence number (`tcp_seq`), invalid ACK (`tcp_ack` + `tcp_ts_up`), bad L4 checksum (`badsum`), or past TCP timestamp (`tcp_ts`). Topology-independent (no hop-count guessing).*

| # | Strategy ID | Proto | Flags / Requirements | Structured `steps` (Compact View) | Source & Notes |
|---|---|---|---|---|---|
| 23 | `tls-t2-fake-badseq` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", tcp_seq="-3000", tls_mod="rnd,dupsid,rndsni", repeats="1")` | `25-fake.sh`, `def.inc`. Classic negative-sequence fake ClientHello with randomized SNI & duplicated real Session ID. |
| 24 | `tls-t2-fake-badseq-padencap` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", tcp_seq="-3000", tls_mod="rnd,dupsid,padencap", repeats="1")` | `25-fake.sh`. `padencap` pads fake TLS to encapsulate real ClientHello length (strong for Kyber/ML-KEM). |
| 25 | `tls-t2-fake-badsum` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", badsum=true, tls_mod="rnd,dupsid,rndsni", repeats="1")` | `25-fake.sh`. Bad TCP checksum decoy. Fast and clean when ISP/NIC does not drop invalid checksums before DPI. |
| 26 | `tls-t2-fake-ts` | `tls` | `requires_tcp_timestamps=true` | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", tcp_ts="-1000", tls_mod="rnd,dupsid,rndsni", repeats="1")` | `25-fake.sh`, `custom/list_https_tls13.txt`. PAWS timestamp fooling; requires Windows `timestamps=enabled`. |
| 27 | `tls-t2-fake-badack-tsup` | `tls` | `requires_tcp_timestamps=true` | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", tcp_ack="-66000", tcp_ts_up=true, tls_mod="rnd,dupsid,rndsni", repeats="1")` | `def.inc` + `25-fake.sh`. `tcp_ts_up` moves TS option to top so Linux servers reject out-of-window ACK without needing `badseq`. |
| 28 | `tls-t2-fakedsplit-badseq` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `fakedsplit(pos="midsld", tcp_seq="-3000")` | `30-faked.sh`. Brackets both split halves with `badseq` fakes. |
| 29 | `tls-t2-fakeddisorder-badseq` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `fakeddisorder(pos="midsld", tcp_seq="-3000")` | `30-faked.sh`. Reverse-order split bracketed with `badseq` fakes. |
| 30 | `tls-t2-hostfakesplit-badseq` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `hostfakesplit(midhost="midsld", tcp_seq="-3000", repeats="1")` | `35-hostfake.sh`. Sends real SNI split at `midsld`, surrounded by fake randomized hostname segments with `badseq`. |
| 31 | `tls-t2-hostfakesplit-ts` | `tls` | `requires_tcp_timestamps=true` | `payload=tls_client_hello`, `out=-d10` → `hostfakesplit(midhost="midsld", tcp_ts="-1000", repeats="1")` | `35-hostfake.sh`. Host-targeted fake split with PAWS timestamp fooling. |
| 32 | `http-t2-fake-badseq` | `http` | — | `payload=http_req`, `out=-d10` → `fake(blob="fake_default_http", tcp_seq="-3000", repeats="1")` | `25-fake.sh`. Fake HTTP GET (`www.iana.org`) with `badseq`. |
| 33 | `http-t2-fakedsplit-badsum` | `http` | — | `payload=http_req`, `out=-d10` → `fakedsplit(pos="midsld", badsum=true)` | `30-faked.sh`. HTTP split with `badsum` fakes. |

### 2.6 Tier 3 — AutoTTL / Fixed TTL / `tcp_md5` / Multi-Stage Combos / QUIC / Discord / STUN (12 Strategies)

*Highest invasiveness: uses hop-count estimation (`ip_autottl`/`ip6_autottl`), fixed TTL, TCP MD5 option (`tcp_md5`), multi-packet fake bursts (`repeats=6..11`), or UDP/QUIC decoy injection & IP fragmentation. Essential for hard RU TSPU blocks (YouTube, Discord voice, Cloudflare/Hetzner 16KB freeze).*

| # | Strategy ID | Proto | Flags / Assets | Structured `steps` (Compact View) | Source & Notes |
|---|---|---|---|---|---|
| 34 | `tls-t3-fake-md5-multidisorder-yt` | `tls` | `init_preset="randomize_default_tls"` | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", tcp_md5=true, repeats="11", tls_mod="rnd,dupsid,sni=www.google.com")` + `multidisorder(pos="1,midsld")` | Exact YouTube profile from `preset2_example.cmd` lines 16–20. High hit rate against RU TSPU YouTube throttling/blocking. |
| 35 | `tls-t3-fake-md5-badseq-multidisorder` | `tls` | `init_preset="randomize_default_tls"` | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", tcp_md5=true, tcp_seq="-10000", repeats="6")` + `multidisorder(pos="midsld")` | Exact general HTTPS profile from `preset2_example.cmd` lines 22–26. Combines `tcp_md5` + `badseq` + reverse disorder. |
| 36 | `tls-t3-fake-autottl-multisplit` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", ip_autottl="-2,3-20", ip6_autottl="-2,3-20", tls_mod="rnd,dupsid,rndsni", repeats="6")` + `multisplit(pos="1,midsld")` | `50-fake-multi.sh`. Dual-stack `autottl` (delta -2, clamp 3..20) + `multisplit`; works when DPI drops `tcp_md5` and ignores `badseq`. |
| 37 | `tls-t3-fake-autottl-md5-fakedsplit` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", ip_autottl="-2,3-20", ip6_autottl="-2,3-20", tcp_md5=true, tls_mod="rnd,dupsid,padencap", repeats="6")` + `fakedsplit(pos="midsld", ip_autottl="-2,3-20", ip6_autottl="-2,3-20", tcp_md5=true)` | `55-fake-faked.sh`. Heavyweight dual-stack combo with `padencap` (handles Kyber + aggressive stateful DPI). |
| 38 | `tls-t3-hostfakesplit-autottl` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `hostfakesplit(disorder_after=true, midhost="midsld", ip_autottl="-2,3-20", ip6_autottl="-2,3-20", repeats="1")` | **Confirmed on VN Steam** (`35-hostfake.sh`, `blockcheck2.log`). Host fake split with disordered tail + dual-stack `autottl`. |
| 39 | `tls-t3-fake-ttl-multisplit` | `tls` | — | `payload=tls_client_hello`, `out=-d10` → `fake(blob="fake_default_tls", ip_ttl="4", ip6_ttl="4", tls_mod="rnd,dupsid,rndsni", repeats="6")` + `multisplit(pos="1,midsld")` | `50-fake-multi.sh`. Fixed TTL=4 fallback when server returns non-standard initial TTL (where `autottl` returns `nil`). Scanner may also sweep `ip_ttl` ∈ `{3, 4, 5, 6}` during deep scan. |
| 40 | `http-t3-fake-autottl-md5-fakedsplit` | `http` | — | `payload=http_req`, `out=-d10` → `fake(blob="fake_default_http", ip_autottl="-2,3-20", ip6_autottl="-2,3-20", tcp_md5=true)` + `fakedsplit(ip_autottl="-2,3-20", ip6_autottl="-2,3-20", tcp_md5=true)` | Exact HTTP profile from `preset2_example.cmd` lines 10–14. |
| 41 | `quic-t3-fake-google-11` | `quic` | `blobs=["quic_google"]`, `wf_parts=["quic_initial_ietf"]` | `payload=quic_initial` → `fake(blob="quic_google", repeats="11")` | Exact YouTube QUIC profile from `preset2_example.cmd` lines 28–30 using `files\quic_initial_www_google_com.bin` (1200 B IETF QUIC v1 Initial). |
| 42 | `quic-t3-fake-default-6` | `quic` | `wf_parts=["quic_initial_ietf"]` | `payload=quic_initial` → `fake(blob="fake_default_quic", repeats="6")` | `90-quic.sh`, `preset2_example.cmd` lines 32–34. General QUIC Initial fake burst using built-in `fake_default_quic`. |
| 43 | `quic-t3-ipfrag-8` | `quic` | `wf_parts=["quic_initial_ietf"]` | `payload=quic_initial` → `send(ipfrag=true, ipfrag_pos_udp="8")` + `drop()` | `90-quic.sh`, `custom/list_quic.txt`. IP-fragments UDP QUIC Initial at byte 8 (immediately after UDP header); note: some ISPs/NATs drop UDP IP fragments. |
| 44 | `udp-discord-t3-fake-zeros` | `udp-discord` | `wf_parts=["discord_media"]` | `filter_l7=["discord"]`, `payload=discord_ip_discovery` → `fake(blob="0x00000000000000000000000000000000", repeats="2")` | `preset2_example.cmd` lines 6, 36–38. Kernel-filtered Discord voice media IP discovery (`UDP dst 50000–50099 / 19294–19344`, 74-byte payload). |
| 45 | `stun-t3-fake-zeros` | `stun` | `wf_parts=["stun"]` | `filter_l7=["stun"]`, `payload=stun` → `fake(blob="0x00000000000000000000000000000000", repeats="2")` | `preset2_example.cmd` lines 7, 36–38. Kernel-filtered STUN Binding Request bypass (WebRTC / Discord / Telegram / WhatsApp calls, magic cookie `0x2112A442`). |

> **QUIC Fallback Policy (per `REOPEN_SPEC.md` §5.6):** If a service uses QUIC (`youtube`, `discord`, Cloudflare sites) and none of strategies #41–#43 pass QUIC probe, Reopen can optionally add a profile `--filter-udp=443 --filter-l7=quic --hostlist=<service> --payload=quic_initial --lua-desync=drop` so browsers immediately fall back to TCP/TLS (which already has a verified bypass strategy) instead of stalling on broken HTTP/3!

---

## 3. Parallel Test Isolation via WinDivert IP Filters

### 3.1 How `blockcheck2.sh` Isolates `winws2.exe` Instances

Inspection of `C:\zapret\blockcheck\zapret2\blockcheck2.sh` (lines 906–914 and 1051–1059) reveals the exact mechanism built into `winws2.exe` for safe concurrent execution without touching unrelated user traffic:

```sh
# blockcheck2.sh lines 906-914:
[ "$IPV" = 6 ] && v="v6"
WF="--wf-l3=ipv${IPV} --wf-${1}-out=$2"
WFRAWF=
for ip in $3; do
    [ -n "$WFRAWF" ] && WFRAWF="$WFRAWF or "
    WFRAWF="${WFRAWF}ip${v}.DstAddr=$ip or ip${v}.SrcAddr=$ip"
done

# blockcheck2.sh lines 1056-1058:
"$WINWS2" --wf-priority=2000 --wf-tcp-empty=1 $WF --wf-raw-filter="$WFRAWF" \
    --lua-init="$GUARD_TIMER" \
    --lua-init=@"$ZAPRET_BASE/lua/zapret-lib.lua" \
    --lua-init=@"$ZAPRET_BASE/lua/zapret-antidpi.lua" "$@"
```

### 3.2 Key WinDivert Isolation Mechanics in `winws2.exe`

1. **Use `--wf-raw-filter`, NOT `--wf-raw`:**
   - `--wf-raw` *replaces* `--wf-tcp-*`, `--wf-udp-*`, `--wf-l3`, `--wf-raw-part`, and `--wf-filter-lan`/`--wf-filter-loopback`, forcing the caller to hand-write full WinDivert filter logic (SYN/ACK matching, loopback exclusion, LAN exclusion, QUIC payload inspection).
   - `--wf-raw-filter` is **AND-combined** by `winws2.exe` with the standard generated WinDivert filter. You keep all of `winws2`'s built-in safe defaults (`--wf-filter-lan=1`, `--wf-filter-loopback=1`, automatic `SYN,ACK` inbound capture for `autottl`/`mss`, `--wf-raw-part` kernel payload pre-filters) while constraining the kernel handle strictly to the target endpoint IP set!
2. **Both `DstAddr` AND `SrcAddr` Are Mandatory:**
   - Outbound packets match `ip.DstAddr=<target>` (or `ipv6.DstAddr=<target>`).
   - Inbound `SYN,ACK` / server replies match `ip.SrcAddr=<target>` (or `ipv6.SrcAddr=<target>`). Without `SrcAddr`, `winws2` never sees the server's `SYN,ACK`, breaking `ip_autottl`/`ip6_autottl` (no `incoming_ttl`), `tcp_mss` discovery, and `oob` (`--in-range=-s1` incoming ACK rewrite)!
3. **Dual-Stack Filter Expression:**
   - Single-family IPv4:
     ```text
     --wf-l3=ipv4 --wf-tcp-out=443 --wf-raw-filter="ip.DstAddr=23.15.142.182 or ip.SrcAddr=23.15.142.182"
     ```
   - Single-family IPv6:
     ```text
     --wf-l3=ipv6 --wf-tcp-out=443 --wf-raw-filter="ipv6.DstAddr=2606:4700::1 or ipv6.SrcAddr=2606:4700::1"
     ```
   - Combined IPv4 + IPv6 (when testing both families of a service in one worker):
     ```text
     --wf-l3=ipv4,ipv6 --wf-tcp-out=443 --wf-raw-filter="ip.DstAddr=23.15.142.182 or ip.SrcAddr=23.15.142.182 or ipv6.DstAddr=2606:4700::1 or ipv6.SrcAddr=2606:4700::1"
     ```
   - *(Note: WinDivert evaluates `ip.*` as false on IPv6 packets and `ipv6.*` as false on IPv4 packets; verify operator precedence with `winws2.exe --dry-run` / `--wf-save` in an integration test and wrap in `(...)` if needed.)*
4. **Duplicate Check & Priority:**
   - `--wf-dup-check=1` (default) rejects two `winws2.exe` instances with the *exact same* filter string. Because parallel workers test **disjoint IP sets**, their compiled filters are distinct and pass dup-check naturally.
   - Assign distinct worker priorities `--wf-priority=2000 + worker_id` (range `-30000..30000`, higher than production default `0`).
   - Stop any active production `winws2.exe` instance before running a full scan (or ensure production instance excludes scanned IPs — stopping production during scan is cleaner and matches `blockcheck2` guidance; during single-service background self-healing, `--wf-priority=2000` with disjoint target IPs or a temporary exclude prevents interference, though stopping/pausing conflicts must be tested).

### 3.3 Rust Scanner Scheduling Invariants

To guarantee zero cross-talk between parallel `winws2.exe` instances:

1. **Up-Front DoH Resolution & IP Pinning:** Resolve all `testEndpoints` for every queued service via DoH (A + AAAA) *before* spawning workers. During probes, connect sockets **directly to the resolved `SocketAddr`** (passing the original hostname only in TLS SNI and HTTP `Host:`) — identical to `curl --connect-to domain::ip:port` in `blockcheck2.sh` line 694. This prevents DNS round-robin from returning an IP outside `--wf-raw-filter`!
2. **IP Conflict Graph (Disjointness Guarantee):**
   - Represent each service $S_i$ by its resolved IP set $I(S_i)$.
   - Two services $S_i, S_j$ **cannot run concurrently** if $I(S_i) \cap I(S_j) \neq \emptyset$ (common for shared CDNs like Cloudflare, Akamai, Fastly, Google).
   - Use a greedy conflict-aware semaphore (e.g., max `4` concurrent workers) where a worker starts $S_j$ only when $I(S_j)$ is disjoint from the union of all currently active worker IP sets.
   - Note: `REOPEN_SPEC.md` §6.3's `infraGroup` optimization already groups shared-CDN services so a strategy is discovered once per group and then verified with a single probe per member service.
3. **Strategy Sequencing Within a Service:** Within one service/group, strategies run **strictly sequentially** (one `winws2.exe` spawn per candidate strategy, killed via Job Object handle close immediately after probe completion or timeout).
4. **Process Lifecycle & Guarding:**
   - Wait for `winws2.exe` startup readiness (~150–250 ms or until WinDivert filter opens; `blockcheck2.sh` calls `minsleep` after spawning).
   - Assign every child `winws2.exe` to its own Windows **Job Object** configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Dropping the handle on timeout, cancellation, or service crash guarantees immediate kernel-enforced termination with zero orphaned processes.
   - Per-attempt timeouts (`REOPEN_SPEC.md` §5.5): TCP connect `4 s`, total probe `8 s`, per-service budget `60 s` (fast scan) / `300 s` (deep scan).
5. **Post-Assembly Verification:** After combining all winning per-service profiles into the single production `winws2.exe` command (`--new` separated), run a final verification pass across all enabled services to confirm no profile ordering or `--hostlist` overlap breaks any service.

---

## 4. Standard vs. Chrome/Kyber (ML-KEM-768) ClientHello Testing

### 4.1 How `blockcheck2-kyber.cmd` Works Locally

Examining `C:\zapret\blockcheck\blockcheck2-kyber.cmd`, `C:\zapret\blockcheck\zapret2\blog_kyber.sh`, and `C:\zapret\cygwin\usr\local\bin\`:

- `blockcheck2.cmd` runs `blog.sh` → `blockcheck2.sh` with `CURL=curl`:
  - `curl 8.10.1 (x86_64-pc-cygwin) libcurl/8.10.1 OpenSSL/3.4.0`
  - Sends a classical TLS 1.3 ClientHello (`X25519` key share = 32 bytes; total ClientHello **~300–517 bytes**, fitting in **1 TCP segment**).
- `blockcheck2-kyber.cmd` runs `blog_kyber.sh` (`CURL=curl-kyber exec "$EXEDIR/blog.sh"`):
  - `curl-kyber.exe` (`7,211,008` bytes): `curl 8.14.1 (x86_64-pc-cygwin) libcurl/8.14.1 OpenSSL/3.5.0`
  - OpenSSL 3.5.0 enables post-quantum hybrid key exchange **`X25519MLKEM768`** (IANA codepoint `0x11EC`, FIPS 203 ML-KEM-768 encapsulation key = **1,184 bytes** + X25519 = **32 bytes** → **1,216-byte** `key_share` extension) by default in TLS 1.3!
  - Total ClientHello expands to **~1,500–1,800+ bytes**, exceeding standard 1,460-byte IPv4 TCP MSS (and 1,440/1,428-byte IPv6/timestamp MSS), so the OS kernel splits the ClientHello across **2 TCP segments** before `winws2` even sees it.

### 4.2 Why DPI & `winws2` Behave Differently on Large Multi-Segment ClientHello

1. **Multi-Packet Reassembly & Replay:** `winws2.exe` buffers multi-segment `tls_client_hello` packets into `desync.reasm_data` and replays them (`replay_first` / `replay_drop` in `zapret-antidpi.lua`). A strategy that only handles single-packet payloads (or disables reassembly via `--reasm-disable`) fails on Chrome/Edge!
2. **SNI Offset Shift:** In Chrome/BoringSSL and OpenSSL 3.5, if `key_share` (1,216+ bytes) precedes `server_name`, the SNI sits past byte ~1,250 (or even in the 2nd TCP segment!), whereas in classical TLS 1.2/1.3 it sits around byte ~100–200. Fixed numeric split offsets like `pos=2` may leave the SNI intact in segment 2, whereas dynamic markers (`midsld`, `sniext+1`, `1,midsld,1220`) resolve the true SNI position inside the reassembled `desync.reasm_data`.
3. **Fake Length Mismatch:** A small 517-byte `fake_default_tls` may not cover/confuse a stateful DPI expecting a ~1,700-byte ClientHello unless `tls_mod=...,padencap` (which pads the fake ClientHello to match `desync.reasm_data`) or `multisplit`/`multidisorder` is combined.
4. **TLS 1.2 vs TLS 1.3 ServerHello:** In TLS 1.2, the server's Certificate (containing domain CN/SAN) is sent **unencrypted**. Some DPIs allow the split ClientHello through but reset the connection upon seeing the server's TLS 1.2 Certificate — requiring `wssize:wsize=1:scale=6` (strategy #21). In TLS 1.3, the server Certificate is encrypted.

### 4.3 How Reopen's Rust Scanner Should Test Both Profiles

Per `REOPEN_SPEC.md` §5.3 and §5.4, a TLS strategy passes only if it succeeds **2 consecutive times** across **all** test endpoints, reading **≥128 KB** (to detect RU TSPU 16 KB freeze and throttling), under **both** ClientHello shapes:

| Probe Variant | TLS Version | Key Exchange | Target Wire Size | Purpose |
|---|---|---|---|---|
| **A1 — Classical TLS 1.2** | TLS 1.2 only | `X25519` / `SECP256R1` | ~250–350 B (1 seg) | Detects DPI inspecting unencrypted TLS 1.2 Server Certificate (`wssize` test) and legacy clients (Steam client, non-PQ apps). |
| **A2 — Classical TLS 1.3** | TLS 1.3 only | `X25519` | ~250–400 B (1 seg) | Baseline single-segment TLS 1.3 SNI inspection (matches standard `curl`). |
| **B — Chrome/Kyber TLS 1.3** | TLS 1.3 only | `X25519MLKEM768` (`0x11EC`) | **≥1,550 B (2 TCP segs)** | Matches Chrome/Edge/Firefox post-quantum multi-segment ClientHello (matches `curl-kyber`). |

#### Recommended Rust Implementation Strategy

- **Option 1 (Recommended — Pure Rust, Zero OpenSSL/Cygwin Dependency in Scanner): `rustls` (0.23.22+) + `aws-lc-rs` crypto provider**
  - **Variant A1 (TLS 1.2):** `ClientConfig::builder_with_provider(classical_provider)` with `with_protocol_versions(&[&TLS12])` and `kx_groups = [X25519, SECP256R1]`.
  - **Variant A2 (TLS 1.3 Classical):** Same `classical_provider` with `with_protocol_versions(&[&TLS13])`.
  - **Variant B (Post-Quantum ML-KEM-768):** `ClientConfig::builder_with_provider(pq_provider)` with `with_protocol_versions(&[&TLS13])` and `kx_groups = [aws_lc_rs::kx_group::X25519MLKEM768, X25519]`.
  - **CRITICAL MSS Boundary Caveat (Must Verify in Unit Test!):** `rustls` + `aws-lc-rs` with `X25519MLKEM768` produces a ClientHello of **~1,454–1,480 bytes** depending on SNI length and offered cipher suites/ALPNs. On IPv4 with MSS=1,460 and Windows TCP timestamps *disabled*, a 1,454-byte ClientHello can barely squeeze into **1 TCP segment**, missing the multi-segment edge case!
  - **How to Guarantee 2-Segment Framing in Variant B (Choose One):**
    1. **Preferred if using `boring2` (BoringSSL, same TLS stack as Chrome) or `wreq`/`rquest`:** Configure BoringSSL with `X25519MLKEM768`, GREASE (`set_grease_enabled(true)`), and Chrome-like extension set (or RFC 7685 `padding` extension `0x0015`), reliably producing a **~1,650–1,900 byte** ClientHello that splits into 2 TCP segments on every Ethernet MTU (1500 B). *(Note: BoringSSL builds via CMake/NASM/Perl on Windows; verify CI ergonomics in `DECISIONS.md`.)*
    2. **Pure-`rustls` Alternative (Zero C++ build toolchain):** Measure `rustls` `X25519MLKEM768` ClientHello wire size in a unit test over loopback. If `< 1,520` bytes for short domains, send a `ClientConfig` with all standard cipher suites + `alpn_protocols = [b"h2", b"http/1.1"]` AND remember that if the OS sends it in 1 segment, we can **either** enable a `rustls` ClientHello padding PR/fork (RFC 7685 `0x0015`) **or** use `tokio::io::AsyncWrite` on the probe socket *only* for a split-write? **No — do NOT use `AsyncWrite` split writes** (that would *simulate* `multisplit` from userspace and cause false positives!). If `rustls` ClientHello is ≤1,460 B, use **`boring2` / `openssl` 3.5** (or ship a minimal static OpenSSL 3.5 / BoringSSL TLS prober) so the OS kernel itself emits a genuine >1,550-byte 2-segment ClientHello!
  - **Do NOT bundle `cygwin\curl-kyber.exe` (7.2 MB + Cygwin DLLs)** into Reopen just for scanning — keeping scanning inside `reopen-core` (Rust) eliminates subprocess overhead, parses exact HTTP status/bytes/TTFB/throughput natively, avoids antivirus flags on bundled curl/cygwin tools, and enables 128 KB freeze detection natively.

> **Important Note on Integrity:** Never modify `ClientHello` bytes *after* a TLS library generates them (e.g., trying to inject RFC 7685 padding in a socket wrapper), because TLS 1.3 hashes the exact `ClientHello` bytes into the handshake transcript (`Finished` MAC) and the handshake will immediately fail with `decrypt_error`! Padding/GREASE/ML-KEM MUST be emitted by the TLS library itself.

---

## 5. Strict Argument Allowlist Specification for `reopen-service`

Because `ReopenService` runs as **`LocalSystem`** (`REOPEN_SPEC.md` §3.3), spawning `winws2.exe` is a critical privilege boundary. `winws2.exe` supports `--lua-init=<arbitrary Lua>`, `--lua-desync=luaexec:code=<arbitrary Lua>`, `--writable=<dir>`, `--debug=@<file>`, `--wf-save=<file>`, and `--pidfile=<file>` — **any** of which could give an unprivileged caller `SYSTEM` code execution or arbitrary file write if exposed!

### 5.1 Defense-in-Depth Architecture

1. **No Raw CLI Arguments Over IPC:** The named-pipe JSON-RPC API (`\\.\pipe\reopen`) NEVER accepts raw `winws2` flags, paths, or Lua code. It accepts only opaque `service_id`s, `strategy_id`s (from the Ed25519-verified `catalogs/strategies.json`), and strictly validated custom domain names (`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`, max 253 chars, ASCII/punycode only).
2. **Compiler + Second-Stage Argv Validator:**
   - **Stage 1 (Compiler):** `reopen-core` compiles structured `Strategy` + `Service` structs into `Vec<OsString>` (direct `CreateProcessW` argv — **NEVER `cmd.exe /c`**, **NEVER shell string concatenation!**).
   - **Stage 2 (Independent Allowlist Gate in `reopen-service`):** Immediately before `Command::new(pinned_winws2_exe)` (after verifying SHA256 of `winws2.exe`, `cygwin1.dll`, `WinDivert.dll`, `WinDivert64.sys`, and all referenced `.lua`/`.bin`/`.txt` assets against compile-time embedded `checksums.json`), an independent validator inspects **every single `argv[1..]` token** against the strict grammar below. Any single unrecognized flag, disallowed function, disallowed character, or out-of-bounds path **aborts spawn** and logs a security alert.

### 5.2 Exact Allowed Flags & Value Regexes

Every argument MUST be passed in `--flag=value` form (or exact flag token `--new` / `--dry-run`) so there is zero ambiguity between flag names and positional values. **Control characters (`\x00-\x1F`, `\x7F`), quotes (`"`, `'`, `` ` ``), shell metacharacters (`;`, `|`, `&`, `$`, `>`, `<` except inside `--out-range`/`--in-range`), and path traversal (`..`) are globally forbidden** except where explicitly allowed below.

| Flag | Allowed Context | Strict Value Regex / Rule | Notes |
|---|---|---|---|
| `--dry-run` | Validation only | *(no value)* | Optional pre-flight check |
| `--wf-l3=<val>` | Global (prod + scan) | `^(ipv4\|ipv6\|ipv4,ipv6)$` | Dual-stack or single-family |
| `--wf-tcp-out=<val>` | Global (prod + scan) | `^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,15}$` (each port `1..=65535`) | No `~` negation needed unless explicitly enabled |
| `--wf-tcp-in=<val>` | Global (prod + scan) | Same port-list grammar as `--wf-tcp-out` | Only emitted if any active strategy has `requires_incoming=true` |
| `--wf-udp-out=<val>` | Global (prod + scan) | Same port-list grammar as `--wf-tcp-out` | e.g., `443` |
| `--wf-udp-in=<val>` | Global (prod + scan) | Same port-list grammar as `--wf-tcp-out` | Rarely needed |
| `--wf-tcp-empty=<val>` | Global (prod + scan) | `^[01]$` | `1` only when needed by `oob`/`pktmod` |
| `--wf-filter-lan=<val>` | Global | `^1$` | Always keep LAN excluded |
| `--wf-filter-loopback=<val>` | Global | `^1$` | Always keep loopback excluded |
| `--wf-priority=<val>` | Scan only (optional prod) | `^(0\|20[0-9]{2})$` | `0` for prod, `2000..2099` for isolated scan workers |
| `--wf-dup-check=<val>` | Global | `^1$` | Always enforce dup check |
| `--wf-raw-part=@<path>` | Global (prod + scan) | Exact canonical path inside `<INSTALL_DIR>\winws2\windivert.filter\` matching allowlisted filename (`windivert_part.(discord_media\|quic_initial_ietf\|stun).txt`) + SHA256 verified | **Inline expressions disallowed**; only pinned static filter files |
| `--wf-raw-filter=<expr>` | **Scan ONLY** | Synthesized exclusively from parsed `IpAddr` list; validated by regex `^((ip\.(DstAddr\|SrcAddr)=([0-9]{1,3}\.){3}[0-9]{1,3}\|ipv6\.(DstAddr\|SrcAddr)=[0-9a-fA-F:]+)( or )?){2,64}$` (plus every IP re-parsed via `std::net::IpAddr::from_str` & confirmed global/non-loopback) | **Never allowed in prod**, never from untrusted string |
| `--lua-init=@<path>` | Global (prod + scan) | Exact canonical path matching **ONLY**: `<INSTALL_DIR>\winws2\lua\zapret-lib.lua` or `<INSTALL_DIR>\winws2\lua\zapret-antidpi.lua` (+ SHA256 verified) | **Zero arbitrary paths** |
| `--lua-init=<preset>` | Global (prod + scan) | Exact string equality against a **1-element hardcoded whitelist**: `fake_default_tls = tls_mod(fake_default_tls,'rnd,rndsni')` (or omit inline Lua completely and put this 1 line inside a hashed static `<INSTALL_DIR>\winws2\lua\reopen-init.lua` — **even safer!**) | **No arbitrary Lua expressions EVER** |
| `--blob=<name>:@<path>` | Global (prod + scan) | `<name>` matches `^(quic_google)$`; `<path>` is exact canonical `<INSTALL_DIR>\winws2\files\quic_initial_www_google_com.bin` (+ SHA256 verified) | Extend enum only when adding new signed binary assets |
| `--new` | Profile boundary | *(no value)* or `--new=^[a-z0-9_-]{1,48}$` | Profile separator |
| `--filter-l3=<val>` | Per-profile | `^(ipv4\|ipv6\|ipv4,ipv6)$` | Optional per-profile L3 restriction |
| `--filter-tcp=<val>` | Per-profile | Same port-list grammar as `--wf-tcp-out` | Port `1..=65535` |
| `--filter-udp=<val>` | Per-profile | Same port-list grammar as `--wf-udp-out` | Port `1..=65535` |
| `--filter-l7=<val>` | Per-profile | Comma-separated subset of `{http, tls, quic, discord, stun}` (max 5 items, regex `^(http\|tls\|quic\|discord\|stun)(,(http\|tls\|quic\|discord\|stun)){0,4}$`) | Exact L7 protocol whitelist |
| `--hostlist=<path>` | Per-profile (prod) | Canonical path strictly inside `%ProgramData%\Reopen\hostlists\` ending in `.txt`, no symlinks/reparse points, owned by SYSTEM/Administrators | Written exclusively by `reopen-service` |
| `--hostlist-exclude=<path>` | Per-profile (prod) | Same confinement as `--hostlist` | e.g., VPN server domain or excluded services |
| `--ipset-exclude-ip=<val>` | Per-profile (prod) | Comma-separated validated IPv4/IPv6 addresses or CIDRs (parsed via `IpNet` / `IpAddr`, max 64 entries) | Used to exclude active VPN server IP when Bypass+VPN co-run |
| `--payload=<val>` | Per-profile | Comma-separated subset of `{tls_client_hello, http_req, quic_initial, discord_ip_discovery, stun, empty}` (regex `^(tls_client_hello\|http_req\|quic_initial\|discord_ip_discovery\|stun\|empty)(,(tls_client_hello\|http_req\|quic_initial\|discord_ip_discovery\|stun\|empty)){0,5}$`) | Exact payload whitelist |
| `--out-range=<val>` | Per-profile | `^([ndbsp][0-9]{1,6})?[-<][ndbsp][0-9]{1,6}$` or `^[ax]$` | e.g., `-d10`, `s1<d1`, `<s1`, `a` |
| `--in-range=<val>` | Per-profile | Same regex as `--out-range` | e.g., `-s1` |
| `--lua-desync=<val>` | Per-profile | Strict structured grammar below (§5.3) | Every function & `k=v` individually validated |

### 5.3 Strict `--lua-desync` Function & Parameter Allowlist

Format: `<func>[:<key>[=<val>]]*` (max 16 parameters per action, max 512 chars total).

1. **Allowed `<func>` names (EXACT enum — 18 functions):**
   `multisplit`, `multidisorder`, `multidisorder_legacy`, `fake`, `fakedsplit`, `fakeddisorder`, `hostfakesplit`, `tcpseg`, `oob`, `syndata`, `wssize`, `http_hostcase`, `http_domcase`, `http_methodeol`, `http_unixeol`, `send`, `pktmod`, `drop`
   *(**EXPLICITLY FORBIDDEN**: `luaexec`, `condition`, `per_instance_condition`, `stopif`, `circular`, `repeater`, `cond_lua`, `detect_payload_str`, `wgobfs`, `ippxor`, `udp2icmp`, `pktdebug`, `argdebug`, `posdebug`, `tls_client_hello_clone`.)*

2. **Allowed `<key>` → `<val>` Regexes (EXACT map; ANY unknown key fails validation):**
   - `pos`: `^(?:(?:-?[0-9]{1,5}|(?:abs|method|host|endhost|sld|midsld|endsld|extlen|sniext)(?:[+-][0-9]{1,4})?))(?:,(?:-?[0-9]{1,5}|(?:abs|method|host|endhost|sld|midsld|endsld|extlen|sniext)(?:[+-][0-9]{1,4})?)){0,9}$`
   - `midhost`: `^(?:-?[0-9]{1,5}|(?:host|endhost|sld|midsld|endsld)(?:[+-][0-9]{1,4})?)$`
   - `urp`: `^(?:b|e|[0-9]{1,5}|(?:host|endhost|sld|midsld|endsld|sniext)(?:[+-][0-9]{1,4})?)$`
   - `seqovl`: `^(?:[0-9]{1,5}|#fake_default_(?:tls|http)|(?:method|host|endhost|sld|midsld|endsld|sniext)(?:[+-][0-9]{1,4})?)$`
   - `seqovl_pattern` / `pattern` / `blob`: `^(?:fake_default_(?:tls|http|quic)|quic_google|0x(?:[0-9a-fA-F]{2}){1,64})$`
   - `tls_mod`: Comma-separated list of tokens, each matching `^(?:rnd|rndsni|dupsid|padencap|none|sni=[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)$` (max 5 tokens; **forbids `sni=%var`**).
   - `host` (for `hostfakesplit`): `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`
   - `spell` (for `http_hostcase`): `^[Hh][Oo][Ss][Tt]$`
   - `ip_ttl` / `ip6_ttl`: Integer `1..=64` (`^([1-9]|[1-5][0-9]|6[0-4])$`)
   - `ip_autottl` / `ip6_autottl`: `^-[1-9],[1-9][0-9]?-[1-9][0-9]?$` (with parsed `min <= max`, `1 <= min <= 32`, `max <= 64`)
   - `tcp_seq` / `tcp_ack` / `tcp_ts`: `^-?[0-9]{1,9}$`
   - `tcp_md5`: *(bare key with no value, OR `^[0-9a-fA-F]{32}$`)*
   - `tcp_flags_set` / `tcp_flags_unset`: Comma-separated subset of `{FIN, SYN, RST, PSH, PUSH, ACK, URG, ECE, CWR}`
   - `badsum`, `tcp_ts_up`, `tcp_nop_del`, `nodrop`, `optional`, `nofake1`, `nofake2`, `nofake3`, `nofake4`, `disorder_after`, `ipfrag`, `ipfrag_disorder`: *(bare key ONLY — value must be absent, except `ipfrag` may optionally be `=ipfrag2` and `disorder_after` may optionally be a valid single `pos` marker)*
   - `repeats`: Integer `1..=20` (`^([1-9]|1[0-9]|20)$`) — caps packet amplification!
   - `ip_id`: `^(seq|rnd|zero|none)$`
   - `ipfrag_pos_udp` / `ipfrag_pos_tcp`: Multiple of 8 in `8..=1280`
   - `wsize`: Integer `1..=65535`
   - `scale`: Integer `0..=14`
   - `ip6_hopbyhop`, `ip6_hopbyhop2`, `ip6_destopt`, `ip6_routing`, `ip6_ah`: *(bare key ONLY — no raw hex needed)*
   - **EXPLICITLY FORBIDDEN KEYS:** `code`, `cond_code`, `fool`, `iff`, `hostkey`, `failure_detector`, `success_detector`, `ifout`, `fwmark`, `delay` (no arbitrary function-name dispatch into `_G[...]`, because `zapret-lib.lua` invokes `_G[desync.arg.fool]`, `_G[desync.arg.ipfrag]`, etc.!).

> **Critical Lua Dispatch Finding:** Reading `zapret-lib.lua` revealed several `_G[arg]` dynamic function calls:
> - Line 1078: `_G[fooling_options.fool](dis, fooling_options)`
> - Line 1207: `_G[frag_func](dis, options.ipfrag)`
> - Line 24: `load(desync.arg.code, fname)` in `luaexec`
> - `zapret-auto.lua` lines 36, 275, 283, 428, 461, 491, 538: `_G[arg]` / `load(...)`
>
> Disallowing `fool`, restricting `ipfrag` to bare `ipfrag` / `ipfrag=ipfrag2`, and banning `luaexec` + `zapret-auto.lua` closes **every** dynamic Lua invocation sink in `zapret-lib.lua` and `zapret-antidpi.lua`!

### 5.4 Explicitly Forbidden CLI Flags (Hard Reject)

`reopen-service` MUST reject any occurrence of:
`--wf-raw`, `--wf-save`, `--writable`, `--chdir`, `--daemon`, `--pidfile`, `--debug` (with `@file`), `--hostlist-auto`, `--hostlist-auto-debug`, `--server`, `--intercept`, `--ssid-filter*`, `--nlm-filter*`, `--nlm-list`, `--comment`, `--cookie`, `--template`, `--import`, `--skip`.

### 5.5 Path Confinement Rules

1. **Read-Only Bundle Directory (`<INSTALL_DIR>\winws2\`):** Installed under `C:\Program Files\Reopen\winws2\` (ACL: writable ONLY by `SYSTEM` and `Administrators`; read/execute for Users). Before every `winws2.exe` spawn, verify:
   - Canonicalized path (`GetFinalPathNameByHandleW` / `std::fs::canonicalize`) begins with the exact canonical `<INSTALL_DIR>\winws2\` prefix.
   - No reparse points / symlinks / NTFS junctions on any path component (`FILE_ATTRIBUTE_REPARSE_POINT` rejected).
   - File SHA256 matches the compile-time embedded `resources/checksums.json` manifest (eliminates TOCTOU if verified on an opened handle or under admin-only ACL dir).
2. **Service-Owned Dynamic Directory (`%ProgramData%\Reopen\hostlists\`):** Created by `ReopenService` with strict DACL (`SYSTEM:F`, `Administrators:F`, Users: Read-only or none). Hostlist files are written atomically (`write temp + rename`) with validated domain names only (`^[a-z0-9.-]+$`, 1 per line, LF line endings, no comments or special chars).
3. **Inline Lua Elimination Recommendation:** Rather than passing `--lua-init="fake_default_tls = tls_mod(fake_default_tls,'rnd,rndsni')"` as inline Lua text, ship a 1-line static file `<INSTALL_DIR>\winws2\lua\reopen-tls-rnd.lua` (SHA256-pinned in `checksums.json`) and load it via `--lua-init=@...` ONLY when `init_preset == "randomize_default_tls"`. That way `--lua-init` **never** accepts non-`@path` values at all!

---

## 6. Local `C:\zapret\zapret-winws` File Manifest, SHA256 Hashes & Licenses

### 6.1 Binary Metadata & Digital Signatures

Verified read-only on `C:\zapret\zapret-winws\` via PowerShell `Get-FileHash -Algorithm SHA256` and `Get-AuthenticodeSignature`:

| Binary | Version / Metadata | Authenticode Signature | Notes |
|---|---|---|---|
| `winws2.exe` | `v1.0.8` (git `93fbe9af8110107f44b70dba1ee956a0902f65b6`, `lua_compat_ver 6`) | NotSigned | Main zapret2 Windows binary (Cygwin x86_64) |
| `cygwin1.dll` | Cygwin POSIX Emulation DLL `3.4.10` (© Cygwin Authors 1996–2023) | NotSigned | Required runtime DLL for `winws2.exe` |
| `WinDivert.dll` | WinDivert 2.2 user-mode DLL | NotSigned | Required runtime DLL for `winws2.exe` |
| `WinDivert64.sys` | WinDivert 2.2 driver (`FileVersion 2.2`, © Basil 2011–2022, `https://reqrypt.org/windivert.html`) | **Valid** (`CN=成都密思听科技有限公司, O=成都密思听科技有限公司, S=四川省, C=CN, SERIALNUMBER=91510107MA7E8Y2876`) | Official EV/WHQL-signed WinDivert 2.2 kernel driver (identical to `blockcheck\zapret2\nfq2\WinDivert64.sys` and `windivert-hide\Monkey64.sys`) |

*Parity check:* All 3 core binaries (`winws2.exe`, `WinDivert.dll`, `WinDivert64.sys`) and all 6 Lua files in `C:\zapret\zapret-winws\` are byte-for-byte identical to `C:\zapret\blockcheck\zapret2\nfq2\` and `C:\zapret\blockcheck\zapret2\lua\`.

### 6.2 Minimal Required Runtime Subset for Reopen (`resources/checksums.json`)

Only **10 files** (~3.9 MB total) from `C:\zapret\zapret-winws\` are needed at runtime by `reopen-service` (exclude `winws.exe`, `elevator.exe`, `killall.exe`, all `.cmd` scripts, `steam.txt`, `list-youtube.txt`, and unused Lua scripts `zapret-auto.lua`, `zapret-obfs.lua`, `zapret-pcap.lua`, `zapret-tests.lua`):

| Relative Path | Bytes | SHA256 | Role in Reopen |
|---|---:|---|---|
| `winws2.exe` | 657,920 | `9118B6B67C9F666F22C86F79323937B8F0D79F4358F1EEC96F6C00CBDD61BED6` | DPI bypass engine |
| `cygwin1.dll` | 2,954,293 | `103104A52E5293CE418944725DF19E2BF81AD9269B9A120D71D39028E821499B` | Required POSIX runtime for `winws2.exe` |
| `WinDivert.dll` | 47,616 | `16ABD6A029E65557C6A309BEA7B13BF81FFF4E193567582E1CDDBF6719F323E0` | WinDivert 2.2 user-mode API |
| `WinDivert64.sys` | 94,144 | `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2` | Signed WinDivert 2.2 x64 kernel driver |
| `lua\zapret-lib.lua` | 95,823 | `79046853613128D8FCBA19921A90EC91187F877EAD6B893B155C1D7F7804E74E` | Core zapret2 Lua library (`COMPAT_VER=6`) |
| `lua\zapret-antidpi.lua` | 51,859 | `FF6165A12D37915A98CAEF6462FE5BDD0138E567E447D1F65E33B5BB4E398424` | Desync functions (`multisplit`, `fake`, etc.) |
| `files\quic_initial_www_google_com.bin` | 1,200 | `F4589C57749F956BB30538197A521D7005F8B0A8723B4707E72405E51DDAC50A` | Fake IETF QUIC v1 Initial blob (`quic_google`) |
| `windivert.filter\windivert_part.quic_initial_ietf.txt` | 157 | `F243DDC22758B9E04838211A3815E43FB3ABE615E6BE29E6A812AE4C72B392E0` | Kernel pre-filter for QUIC Initial |
| `windivert.filter\windivert_part.discord_media.txt` | 581 | `2F2DEAF49ED68EB684258497134181753188F2B475161DEB244488A53872B7C5` | Kernel pre-filter for Discord UDP voice discovery |
| `windivert.filter\windivert_part.stun.txt` | 96 | `2A14F470B00CD9704003E0CADE500086398F9222C858D9AE944BDEB89F520595` | Kernel pre-filter for STUN (voice/WebRTC calls) |

### 6.3 Complete Manifest of All 34 Files in `C:\zapret\zapret-winws\` (Plus Alt Drivers)

| Relative Path (under `C:\zapret\zapret-winws\`) | Bytes | SHA256 |
|---|---:|---|
| `cygwin1.dll` | 2,954,293 | `103104A52E5293CE418944725DF19E2BF81AD9269B9A120D71D39028E821499B` |
| `elevator.exe` | 4,096 | `4B77A2B64D3CAA76F5B275CED678D19332F4EBC979B8F67B65B088CB4B28865B` |
| `enable_timestamps.cmd` | 190 | `0FD957F6CF124EF0071BFB5425C8BA16CA077029582ECEB9EC23283ADB68A88D` |
| `killall.exe` | 20,992 | `2F951BB0AF80004DD292D7E1C2E5AD25112779407EC50A925705D87EE374688E` |
| `preset1_example.cmd` | 1,077 | `186259C06B7710AB3BE444D5A9383077CDA7778732DB0E1D946E8770D87AB73B` |
| `preset2_example.cmd` | 1,853 | `5C1D292DC8FBA783C51E8F023385E6262745F5AD37B229615312E56988315FC7` |
| `preset2_wireguard.cmd` | 463 | `3EC31502138CA2701E789AD752B0BE0CAD1A7316446CDFE8E0199587D2AA0587` |
| `service1_create.cmd` | 2,261 | `BB7B50E22A963EEBCEFC9A8C6F766215E266ACF9C50C51CF59CB16F97557DD56` |
| `service2_create.cmd` | 3,183 | `E94C249503CF977040F48631FFBFA859E4CFADF608BC453FEBE8CA45BCD9A054` |
| `service_create.cmd` | 2,261 | `BB7B50E22A963EEBCEFC9A8C6F766215E266ACF9C50C51CF59CB16F97557DD56` |
| `service_del.cmd` | 91 | `E47BCE2FE5FEBDC9B23F962B9F5B73AA21ECC7691590978008698DCD834E649F` |
| `service_start.cmd` | 34 | `E0ED11F1BE1E0DDBE7F281FE5E60F76A9B537A8C134C368175D27B7FDF0288EB` |
| `service_stop.cmd` | 34 | `20CF3A9E4B4592B32B6F7353BD20C28D073A13A4CAC932D025DB4618DAE04488` |
| `steam.txt` *(local user file)* | 145 | `00E89DB03A7533CBD611B22FA0C79FFE7CEB7F162DF05F4B3F40BD40C5A5DB7C` |
| `WinDivert.dll` | 47,616 | `16ABD6A029E65557C6A309BEA7B13BF81FFF4E193567582E1CDDBF6719F323E0` |
| `WinDivert64.sys` | 94,144 | `8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2` |
| `windivert_delete.cmd` | 320 | `84242882CDDE32F0E4D01F2E314ADE6C453CCEE408135E4EE3410CF0B9EFCB8D` |
| `winws.exe` | 223,232 | `2DA71E80878DC270AC83F5893ECBB841F9752A57F1DA8FF9325636B4346BC632` |
| `winws2.exe` | 657,920 | `9118B6B67C9F666F22C86F79323937B8F0D79F4358F1EEC96F6C00CBDD61BED6` |
| `_CMD_ADMIN.cmd` | 51 | `AD3531670266C5A6FE897AA1695AF94E3C72FBBCFB7EC47329C0F129E88C9B94` |
| `files\list-youtube.txt` | 277 | `47EA8A9CA11EB9AD833E5F22D12E8857400880E8F555F45687230CE8BA57D299` |
| `files\quic_initial_www_google_com.bin` | 1,200 | `F4589C57749F956BB30538197A521D7005F8B0A8723B4707E72405E51DDAC50A` |
| `lua\zapret-antidpi.lua` | 51,859 | `FF6165A12D37915A98CAEF6462FE5BDD0138E567E447D1F65E33B5BB4E398424` |
| `lua\zapret-auto.lua` | 21,642 | `030EB5E592438F47BC22D8F425F000F193649F80078AAEBEB4E2F91622E9F4C6` |
| `lua\zapret-lib.lua` | 95,823 | `79046853613128D8FCBA19921A90EC91187F877EAD6B893B155C1D7F7804E74E` |
| `lua\zapret-obfs.lua` | 21,390 | `A6A3808D1DD21977AEAE34603289B46E09DD8EBC4AEF31BA6544224FAAA2444B` |
| `lua\zapret-pcap.lua` | 1,441 | `6866C37C92FBC62075ACCF94228DA48AF618C7F416EDC682EBA99B2196E05F45` |
| `lua\zapret-tests.lua` | 37,399 | `82664CB50A751A531B63DCE094AC03DE5045B16B489E726FF32A9A1034811459` |
| `windivert.filter\README.txt` | 1,557 | `BE9AD4622296C463F1CF278C4F97BE0C7EABAFF9E79AD36262A8255FAFD2B216` |
| `windivert.filter\windivert_part.dht.txt` | 87 | `0E0D071239995332C2E45E60C59C5BB3D70233426E430A7BABB24B18B75E90C0` |
| `windivert.filter\windivert_part.discord_media.txt` | 581 | `2F2DEAF49ED68EB684258497134181753188F2B475161DEB244488A53872B7C5` |
| `windivert.filter\windivert_part.quic_initial_ietf.txt` | 157 | `F243DDC22758B9E04838211A3815E43FB3ABE615E6BE29E6A812AE4C72B392E0` |
| `windivert.filter\windivert_part.stun.txt` | 96 | `2A14F470B00CD9704003E0CADE500086398F9222C858D9AE944BDEB89F520595` |
| `windivert.filter\windivert_part.wireguard.txt` | 166 | `DA68586267462B29E3E370203CE0369AE2BAA25A07AA2DEAB5FB44D69FEF27BE` |

Alternative drivers present in `C:\zapret\` (for reference only; Reopen v1 targets Windows 10/11 x64):
- `arm64\WinDivert64.sys` (79,808 B, `55CD5C827A28FC91448F2AD1AE629E3FC951F07726819AEB035969DFBF3712C9`) — requires Windows testsigning mode (`readme.md` line 10).
- `win7\WinDivert.dll` (47,104 B, `6110BFA44667405179C3E15E12AF1B62037E447ED59B054B19042032995E6C7E`) / `win7\WinDivert64.sys` (90,456 B, `66B458D7AD2EA9DB7771F656892BF95A330CF243F4914CD01FBCDBD3B3EAACC3`).
- `windivert-hide\Monkey64.sys` (94,144 B, identical SHA256 to `WinDivert64.sys`) & patched `windivert-hide\WinDivert.dll` (45,568 B, `944368B7A6EB0A97701E152A9171267DB66377CC31BDE415AB5DA22C7A09CC43`). **Do NOT ship `windivert-hide` in Reopen:** `REOPEN_SPEC.md` §5.8 uses a transparent Gaming Mode (pause bypass & unload WinDivert while anti-cheat runs) instead of trying to hide the driver.

### 6.4 License Audit & `docs/THIRD_PARTY_NOTICES.md` Requirements

> **Local Bundle Finding:** Recursive scan of `C:\zapret` confirmed **no `LICENSE` or `COPYING` file is included inside `C:\zapret`** (only `readme.md` and component `README.txt` files exist locally). Upstream licenses were verified against official repositories/documentation and MUST be included in `docs/THIRD_PARTY_NOTICES.md` and the NSIS installer:

| Component | Upstream Source | License | Redistribution Obligations for Reopen |
|---|---|---|---|
| `winws2.exe`, `lua\*.lua`, `windivert.filter\*`, `files\quic_initial_www_google_com.bin` | `https://github.com/bol-van/zapret2` & `https://github.com/bol-van/zapret-win-bundle` | **MIT License** (`docs/LICENSE.txt` in upstream repo) | Include MIT license text and copyright notice in `THIRD_PARTY_NOTICES.md`. |
| `WinDivert.dll`, `WinDivert64.sys` (v2.2) | `https://reqrypt.org/windivert.html` (`https://github.com/basil00/Divert`) | **Dual-licensed LGPLv3 / GPLv2** (© Basil 2011–2022) | Comply under **LGPLv3**: ship unmodified DLL/driver, include LGPLv3 + GPLv3 full license text, copyright notice, and link/offer for corresponding WinDivert 2.2 source code. *(Note for `DECISIONS.md`: `winws2.exe` is an independent executable linked against `WinDivert.dll`, not linked into Reopen's Rust binaries, so Reopen's own license is unaffected; keep `WinDivert.dll` dynamically loaded as a separate file.)* |
| `cygwin1.dll` (v3.4.10) | `https://cygwin.com/` | **LGPLv3+ with Cygwin Linking Exception** (© Cygwin Authors 1996–2023) | Include Cygwin license notice & LGPLv3 text, plus written offer / pointer to Cygwin 3.4.10 source archive (`cygwin-3.4.10-1-src`). Because `winws2.exe` is MIT-licensed and spawned as a separate process, the linking exception + process boundary keeps Reopen's own Rust/TS code independent. |

---

## 7. Key Open Decisions & Verification Items for Implementation

1. **Inline `--lua-init` vs. Static File:** Recommend adding a 1-line static file `winws2\lua\reopen-tls-rnd.lua` (`fake_default_tls = tls_mod(fake_default_tls,'rnd,rndsni')`, SHA256-pinned) so `--lua-init` ONLY ever accepts `@<pinned_path>` and never inline Lua strings.
2. **Variant B (Kyber/ML-KEM) Wire Length Verification:** During `reopen-core` implementation, add an automated loopback capture test verifying whether `rustls` + `aws-lc-rs` (`X25519MLKEM768`) reliably exceeds 1,460 bytes for short SNIs (e.g. `x.com`, `t.me`). If `< 1,500` bytes on short SNIs, evaluate `boring2` (BoringSSL with Chrome GREASE + padding) or `openssl` 3.5 so Variant B always produces a genuine 2-segment ClientHello.
3. **Windows TCP Timestamps for Tier 2 `tcp_ts` Strategies:** Strategies #26, #27, and #31 require Windows TCP timestamps (`netsh interface tcp set global timestamps=enabled`). `reopen-service` should read current timestamp status first (read-only) and skip `requires_tcp_timestamps=true` strategies during fast scan unless already enabled, avoiding unnecessary system TCP stack mutations.
4. **`--wf-raw-filter` Dual-Stack Integration Test:** Confirm via `winws2.exe --wf-l3=ipv4,ipv6 --wf-tcp-out=443 --wf-raw-filter="ip.DstAddr=1.1.1.1 or ip.SrcAddr=1.1.1.1 or ipv6.DstAddr=2606:4700:4700::1111 or ipv6.SrcAddr=2606:4700:4700::1111" --dry-run` (and `--wf-save`) on a live dev machine that WinDivert 2.2 compiles the combined IPv4+IPv6 OR expression cleanly.
