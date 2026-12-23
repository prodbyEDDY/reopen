<div align="center">

<img src="apps/desktop/src-tauri/icons/128x128.png" width="88" alt="Reopen" />

# Reopen

**Brings back blocked and throttled websites with one button.**<br/>
Free, no sign-up, and your IP address stays the same.

[Русский](README.md) · **English**

[![Download](https://img.shields.io/github/v/release/prodbyEDDY/reopen?label=Download&style=for-the-badge&color=2ea043)](https://github.com/prodbyEDDY/reopen/releases/latest)

![Windows 10/11](https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-0078D4?logo=windows&logoColor=white)
![License GPL-3.0](https://img.shields.io/github/license/prodbyEDDY/reopen?color=blue)
![Downloads](https://img.shields.io/github/downloads/prodbyEDDY/reopen/total?color=orange)
![Rust + Tauri](https://img.shields.io/badge/Rust%20%2B%20Tauri%202-000000?logo=rust)

<br/>

<img src="docs/screenshots/home.png" width="760" alt="Reopen home screen" />

<sub>The interface is available in English too — screenshots show the Russian version.</sub>

</div>

---

## What is it

Reopen is a Windows app that unblocks websites and services your internet provider **blocks or slows down** — YouTube, Discord, Steam, Reddit, Medium and many more.

Press one button: Reopen checks what doesn't work for you, finds the method that works with *your* provider, and turns it on. Nothing to configure.

- 🟢 **It's not a VPN.** Your IP address doesn't change, your speed doesn't drop, and websites don't think you're in another country.
- 🏦 **Banking, government and everyday sites work exactly as before** — Reopen only touches traffic of the services you choose.
- 🔒 **Collects nothing.** No history, no accounts, no ads. The code is open, so you can check.
- 🆓 **Free forever.** Open source under GPL-3.0.

## How to use

1. **Download** `Reopen_x.x.x_x64-setup.exe` from the [releases page](https://github.com/prodbyEDDY/reopen/releases/latest) and run it.
2. **Click "Scan network".** Reopen tests popular services (usually in less than a minute) and finds a working method for each one.
3. **Done.** Bypass is on — just use your normal browser. Reopen stays quietly in the system tray and re-checks everything by itself if your provider changes something.

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/scan.png" alt="Service scan" /></td>
    <td width="50%"><img src="docs/screenshots/vpn.png" alt="VPN screen" /></td>
  </tr>
  <tr>
    <td align="center"><b>Scan</b> — see what works and what doesn't</td>
    <td align="center"><b>VPN</b> — only for what the bypass can't open</td>
  </tr>
</table>

## Features

| | |
|---|---|
| ⚡ **One button** | On and off. No configs, no lists, no command line. |
| 🔍 **Smart scan** | Detects your country and provider, tests services and picks a working method out of 45. Whatever already opens keeps working during a scan. |
| 🌍 **Ready-made service lists** | Russia — 100 verified services, Vietnam — 54. The country is detected automatically. |
| 🛡️ **Safe DNS** | Protects website addresses from being spoofed by your provider (IPv4 and IPv6) — only for selected services. |
| 🌐 **Optional VPN of your own** | For sites that block by IP or by country, add your own link or subscription (vless, vmess, trojan, shadowsocks, hysteria2, tuic, wireguard). Only those sites will go through it. |
| 🎮 **Game mode** | Pauses automatically when a game with anti-cheat starts (Vanguard, FACEIT, EAC, BattlEye) and resumes afterwards. |
| 🔄 **Auto-check** | Every 10 minutes sees whether services still open. If something stops working, quietly finds a new method in the background. |
| ⬆️ **Updates** | Checks GitHub for a new version once a day and updates in one click. Settings and the methods found are kept. |
| 🇬🇧 🇷🇺 **English and Russian** | Picked automatically, can be switched in Settings. |

<div align="center">
  <img src="docs/screenshots/settings.png" width="640" alt="Reopen settings" />
</div>

## How it works (in plain words)

Providers block websites with a special filter called DPI. It looks at the very beginning of a connection — for example, the name of the site you're connecting to — and if it recognises a "forbidden" site, it cuts or slows the connection.

Reopen slightly changes **how** the beginning of the connection looks: for example, it splits it into pieces or adds a decoy packet. The provider's filter no longer recognises the site and lets the traffic through, while the site itself receives exactly the same data as usual. Your encryption and data are left untouched.

Under the hood it uses the proven open-source engine [zapret2](https://github.com/bol-van/zapret2) and the [WinDivert](https://reqrypt.org/windivert.html) driver. Reopen adds a friendly interface, automatic tuning for your provider and protection from common mistakes.

## FAQ

<details>
<summary><b>Is it safe? My antivirus complains about a file</b></summary>

Reopen uses the WinDivert network driver, so Windows Defender sometimes wrongly flags `winws2.exe` (for example as `Trojan:Win32/Suschil!rfn`). This is a false positive: all the code is open, and third-party files are downloaded only from official sources and verified by SHA-256.

**Don't disable your antivirus.** If a file was quarantined: *Windows Security* → *Protection history* → find the entry for `winws2.exe` or Reopen → *Restore*.

Until the installer is code-signed, SmartScreen may show a warning: click *More info* → *Run anyway*.
</details>

<details>
<summary><b>Why does it need administrator rights?</b></summary>

Changing how network packets look requires a system driver and a Windows service (`ReopenService`). Rights are requested once, during installation. The app window itself runs without admin rights.
</details>

<details>
<summary><b>How is this different from a VPN?</b></summary>

A VPN sends all your traffic through a server in another country: your IP changes, speed often drops, and some sites (banks, government portals) may refuse to open. Reopen doesn't send anything anywhere — traffic goes directly, the provider's filter just doesn't recognise it.

Some services, however, are blocked not by providers but by the sites themselves, based on your country (ChatGPT or Spotify, for example). A bypass can't help there, so you can add your own VPN: only those services go through it, everything else stays direct. Reopen has no servers of its own and doesn't sell VPN.
</details>

<details>
<summary><b>A specific service doesn't work. What should I do?</b></summary>

1. Click *Rescan* — the method may have stopped working after your provider changed something.
2. Make sure other VPNs and bypass tools are off: Cloudflare WARP, GoodbyeDPI, another `winws`. They interfere with each other.
3. Still broken? [Open an issue](https://github.com/prodbyEDDY/reopen/issues/new/choose) with your provider and the service. You can export diagnostics in Settings — all secrets in it are hidden automatically.
</details>

<details>
<summary><b>Will an anti-cheat ban me?</b></summary>

Kernel-level anti-cheats (Vanguard, FACEIT AC, Easy Anti-Cheat, BattlEye) conflict with the network driver. That's why *Pause when anti-cheat games launch* is on by default: Reopen turns the bypass off for the duration of the game and back on afterwards.
</details>

<details>
<summary><b>What data does Reopen collect?</b></summary>

No personal data. VPN links are stored only on your computer, encrypted with Windows DPAPI. Anonymous "which method worked" statistics are **off** by default and only turned on manually. Every network request is described in the [privacy policy](docs/PRIVACY.md).
</details>

<details>
<summary><b>How do I uninstall it?</b></summary>

*Settings* → *Apps* → Reopen → *Uninstall*. Uninstalling restores your previous DNS settings, stops and removes the service and unloads the WinDivert driver (if nothing else uses it).

Your settings, the methods found and your VPN links (encrypted) stay in `%ProgramData%\Reopen` for the next installation. To erase them too, tick *Delete the application data* in the uninstaller.
</details>

<details>
<summary><b>How do I update?</b></summary>

When a new version is out, an "Update X.Y.Z" button appears in the sidebar. Click it and answer *Yes* to Windows: Reopen updates and opens again. To check right away, go to *Settings* → *Updates*.

Versions 0.1.0 and 0.1.1 cannot update themselves: download the new installer from the [releases page](https://github.com/prodbyEDDY/reopen/releases/latest) and install it over the old one, your settings are kept.
</details>

## For developers

Reopen is written in **Rust** (service and core) and **React + TypeScript** (UI inside a [Tauri 2](https://tauri.app) shell).

```text
apps/desktop/          Tauri 2 shell + React/TypeScript/Zustand UI + tray
crates/reopen-core/    Scanner, 45 winws2 strategies, DNS, VPN parsers, sing-box config generator
crates/reopen-service/ Windows service (LocalSystem), secured named pipe, DPAPI, game mode
crates/reopen-ipc/     Strictly typed protocol between the UI and the service
catalogs/              Service (RU + VN) and strategy catalogs, JSON schemas
locales/               ru.json / en.json translations
server/                Optional anonymous statistics server (Node + Docker)
docs/                  Design decisions, privacy, research
```

**Build** (Windows 10/11 x64; requires Rust stable MSVC, Node.js 24+, pnpm 12+, WebView2):

```powershell
pnpm install
pnpm check                      # i18n, TypeScript, Vitest, Rust tests
.\resources\fetch.ps1           # download winws2 + sing-box, verified by SHA-256
pnpm --filter @reopen/desktop tauri build --bundles nsis
```

Publishing a new version (with auto-update) is described in [docs/RELEASING.md](docs/RELEASING.md) (Russian).

Run the service without the installer: `scripts\dev-run-service.cmd` (Ctrl+C stops it and rolls back DNS); watch events with `scripts\dev-rpc.ps1 -Watch`.

Want to help? See [CONTRIBUTING.md](CONTRIBUTING.md). Reports about which services work with different providers are especially valuable.

## Credits

- [bol-van/zapret2](https://github.com/bol-van/zapret2) — the DPI bypass engine everything is built on.
- [WinDivert](https://reqrypt.org/windivert.html) — packet interception on Windows.
- [sing-box](https://github.com/SagerNet/sing-box) — the core behind VPN mode.
- [Tauri](https://tauri.app), [Lucide](https://lucide.dev), [Inter](https://rsms.me/inter/) and [others](docs/THIRD_PARTY_NOTICES.md).

Reopen is an independent project and is not affiliated with the authors of these components.

## License

[GPL-3.0](LICENSE) © 2026 Reopen Contributors. You're free to use, study, modify and share it — as long as modified code stays open too.

<div align="center">
<sub>If Reopen helped you, give the repo a ⭐ so others can find it.</sub>
</div>
