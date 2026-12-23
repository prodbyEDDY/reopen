# Third-Party Software Notices (Reopen)

Reopen itself is licensed under the **GNU General Public License v3.0 (GPL-3.0-only)**.
Below is the complete inventory of third-party software, binaries, fonts, and icons used or bundled by Reopen.

| Component | Source | License | Notes & Obligations |
|---|---|---|---|
| **zapret2 v1.0.8 (`winws2.exe`, `lua/*.lua`, `files/*`, `windivert.filter/*`)** | https://github.com/bol-van/zapret2 (release archive); the three `windivert.filter` parts are kept in `resources/windivert.filter` | MIT License (© bol-van) | Spawned as a separate verified process; unmodified files pinned by SHA-256. |
| **WinDivert (`WinDivert.dll`, `WinDivert64.sys` v2.2)** | https://reqrypt.org/windivert.html (https://github.com/basil00/Divert) | Dual LGPL-3.0 / GPL-2.0 (© Basil 2011–2022) — used under **LGPL-3.0** | Shipped unmodified as dynamically loaded DLL + signed kernel driver; source available upstream. |
| **Cygwin runtime (`cygwin1.dll` v3.4.10)** | https://cygwin.com/ | LGPL-3.0-or-later with Cygwin Linking Exception (© Cygwin Authors) | Runtime dependency of `winws2.exe`; corresponding Cygwin 3.4.10 source available at https://cygwin.com/packages/summary/cygwin-src.html. |
| **sing-box (`sing-box.exe` v1.14.6)** | https://github.com/SagerNet/sing-box | GPL-3.0-or-later with Section 7 non-affiliation/name restriction (© nekohasekai) | Spawned as an unmodified separate process. Reopen is an independent project and is NOT affiliated with or endorsed by SagerNet/sing-box. |
| **Wintun (`wintun.dll` v0.14.1, embedded inside `sing-box.exe`)** | https://www.wintun.net/ (https://git.zx2c4.com/wintun) | Source: GPL-2.0-only; Prebuilt signed DLL: WireGuard LLC Prebuilt Binaries License | Embedded inside unmodified `sing-box.exe` via `sing-tun`; used exclusively via Permitted API. Reopen is not affiliated with or endorsed by WireGuard LLC. |
| **Tauri 2 and its plugins (deep-link, notification, single-instance, updater)** | https://github.com/tauri-apps/tauri & https://github.com/tauri-apps/plugins-workspace | MIT OR Apache-2.0 | Desktop application shell. |
| **Rust libraries linked into the service and the app** | https://crates.io | MIT and/or Apache-2.0 (tokio, tracing, serde, reqwest, tokio-rustls, httparse, futures-util, windows-sys, windows-service, winreg, chrono, url, regex, zip and others); Apache-2.0 OR ISC OR MIT (rustls, rustls-native-certs); BSD-3-Clause (ed25519-dalek); CDLA-Permissive-2.0 (webpki-roots); MIT OR Apache-2.0 OR Zlib (static_vcruntime) | The full tree with exact versions is in `Cargo.lock`; `cargo metadata` prints the licence of every crate. |
| **Microsoft Visual C++ runtime (`vcruntime`, static)** | Visual Studio Build Tools / Windows SDK | Microsoft distributable code; a System Library in the sense of section 1 of the GPL-3.0 | Linked into `reopen-service.exe` and `reopen-desktop.exe`, because the DLL is not part of Windows. |
| **React & React DOM** | https://github.com/facebook/react | MIT License (© Meta Platforms, Inc.) | User interface library. |
| **Zustand** | https://github.com/pmndrs/zustand | MIT License | State management. |
| **i18next & react-i18next** | https://github.com/i18next/i18next | MIT License | Internationalization (RU/EN). |
| **lucide-react** | https://github.com/lucide-icons/lucide | ISC License (+ MIT for Feather Icons derivatives, © Cole Bemis) | Linear iconography (16px, stroke 1.5). |
| **Inter Font (`@fontsource/inter`)** | https://github.com/rsms/inter | SIL Open Font License 1.1 (OFL-1.1, © Rasmus Andersson) | Bundled locally; no runtime CDN requests. |
| **JetBrains Mono (`@fontsource/jetbrains-mono`)** | https://github.com/JetBrains/JetBrainsMono | SIL Open Font License 1.1 (OFL-1.1, © JetBrains s.r.o.) | Bundled locally for ASCII dithering and monospace metadata. |
| **Rule-sets `.srs` (`sing-geosite`, `sing-geoip`)** | https://github.com/SagerNet/sing-geosite & https://github.com/SagerNet/sing-geoip | Upstream repo license: *не проверено* (verify before installer bundling; derived from `v2fly/domain-list-community` MIT & MaxMind GeoLite2 CC BY-SA 4.0) | Fetched via `resources/fetch.ps1`, not committed to git. |
