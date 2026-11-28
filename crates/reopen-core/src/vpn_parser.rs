use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, TimeZone, Utc};
use reopen_ipc::{SubscriptionInfo, VpnServerSummary};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use thiserror::Error;
use url::Url;

/// Recommended User-Agent rotation for Marzban / Remnawave / 3x-ui panels (DECISIONS D-005).
pub const SUBSCRIPTION_USER_AGENTS: &[&str] = &[
    "v2rayNG/1.8.16",
    "ClashMetaForAndroid/2.11.0",
    "SFI/1.14.6",
    "Reopen/1.0",
];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VpnParseError {
    #[error("encrypted Happ format is not supported by third-party clients")]
    EncryptedHappFormat,
    #[error("unsupported transport: {0}")]
    UnsupportedTransport(String),
    #[error("HTML response received instead of VPN subscription")]
    HtmlResponse,
    #[error("invalid VPN link or subscription: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsConfig {
    pub enabled: bool,
    pub server_name: Option<String>,
    pub insecure: bool,
    pub alpn: Vec<String>,
    pub utls_fingerprint: Option<String>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub disable_sni: bool,
    pub ech_config: Option<String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_name: None,
            insecure: false,
            alpn: Vec::new(),
            utls_fingerprint: None,
            reality_public_key: None,
            reality_short_id: None,
            disable_sni: false,
            ech_config: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransportConfig {
    pub kind: String, // ws | grpc | httpupgrade | http | quic
    pub path: Option<String>,
    pub host: Option<String>,
    pub service_name: Option<String>,
    pub max_early_data: Option<u32>,
    pub early_data_header_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VpnProtocol {
    Vless {
        uuid: String,
        flow: Option<String>,
        packet_encoding: Option<String>,
        tls: TlsConfig,
        transport: Option<TransportConfig>,
    },
    Vmess {
        uuid: String,
        alter_id: u16,
        security: String,
        tls: TlsConfig,
        transport: Option<TransportConfig>,
    },
    Trojan {
        password: String,
        tls: TlsConfig,
        transport: Option<TransportConfig>,
    },
    Shadowsocks {
        method: String,
        password: String,
        plugin: Option<String>,
        plugin_opts: Option<String>,
    },
    Hysteria2 {
        password: String,
        server_ports: Vec<String>,
        obfs_type: Option<String>,
        obfs_password: Option<String>,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        tls: TlsConfig,
        pin_sha256_warning: bool,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion_control: String,
        udp_relay_mode: String,
        zero_rtt_handshake: bool,
        tls: TlsConfig,
    },
    Wireguard {
        private_key: String,
        public_key: String,
        pre_shared_key: Option<String>,
        addresses: Vec<String>,
        mtu: u16,
        reserved: Option<[u8; 3]>,
    },
}

impl VpnProtocol {
    pub fn protocol_label(&self) -> &'static str {
        match self {
            VpnProtocol::Vless { tls, .. } if tls.reality_public_key.is_some() => "VLESS Reality",
            VpnProtocol::Vless { .. } => "VLESS",
            VpnProtocol::Vmess { .. } => "VMess",
            VpnProtocol::Trojan { .. } => "Trojan",
            VpnProtocol::Shadowsocks { .. } => "Shadowsocks",
            VpnProtocol::Hysteria2 { .. } => "Hysteria2",
            VpnProtocol::Tuic { .. } => "TUIC",
            VpnProtocol::Wireguard { .. } => "WireGuard",
        }
    }

    pub fn is_dpi_vulnerable_in_ru(&self) -> bool {
        match self {
            VpnProtocol::Wireguard { .. } => true,
            VpnProtocol::Vless { tls, .. } => tls.reality_public_key.is_none(),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VpnServerConfig {
    pub id: String,
    pub name: String,
    pub country_code: String,
    pub host: String,
    pub port: u16,
    pub protocol: VpnProtocol,
}

impl VpnServerConfig {
    /// Builds a UI-safe summary containing ONLY hostname and metadata — NEVER secrets (Section 3.6).
    pub fn to_summary(&self, selected: bool, ping_ms: Option<u32>) -> VpnServerSummary {
        VpnServerSummary {
            id: self.id.clone(),
            name: self.name.clone(),
            country_code: self.country_code.clone(),
            host: self.host.clone(),
            protocol: self.protocol.protocol_label().to_string(),
            ping_ms,
            selected,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SubscriptionMeta {
    pub title: Option<String>,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire_at: Option<DateTime<Utc>>,
    pub update_interval_hours: Option<u32>,
}

impl SubscriptionMeta {
    pub fn to_info(&self, id: &str, fallback_title: &str) -> SubscriptionInfo {
        let used = self.upload.unwrap_or(0).saturating_add(self.download.unwrap_or(0));
        let remaining_bytes = self.total.filter(|&t| t > 0).map(|t| t.saturating_sub(used));
        let expired_time = self.expire_at.map(|e| e < Utc::now()).unwrap_or(false);
        let depleted_quota = remaining_bytes.map(|r| r == 0).unwrap_or(false);
        SubscriptionInfo {
            id: id.to_string(),
            title: self
                .title
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| fallback_title.to_string()),
            remaining_bytes,
            total_bytes: self.total.filter(|&t| t > 0),
            expire_at: self.expire_at,
            expired: expired_time || depleted_quota,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedSubscription {
    pub servers: Vec<VpnServerConfig>,
    pub meta: SubscriptionMeta,
}

fn clean_input(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('\u{FEFF}')
        .replace('\r', "")
}

fn decode_base64_flex(input: &str) -> Result<Vec<u8>, VpnParseError> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(VpnParseError::Invalid("empty base64".into()));
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&compact) {
            return Ok(bytes);
        }
    }
    // Try stripping trailing '=' and decoding with NO_PAD
    let stripped = compact.trim_end_matches('=');
    STANDARD_NO_PAD
        .decode(stripped)
        .or_else(|_| URL_SAFE_NO_PAD.decode(stripped))
        .map_err(|_| VpnParseError::Invalid("invalid base64 payload".into()))
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn make_server_id(proto: &str, host: &str, port: u16, name: &str) -> String {
    let mut h = Sha256::new();
    h.update(proto.as_bytes());
    h.update(b"|");
    h.update(host.as_bytes());
    h.update(b"|");
    h.update(port.to_string().as_bytes());
    h.update(b"|");
    h.update(name.as_bytes());
    format!("srv-{}", &hex::encode(h.finalize())[..12])
}

pub fn guess_country_code(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let rules: &[(&[&str], &str)] = &[
        (&["🇳🇱", "netherlands", "amsterdam", "нидерланд", "амстердам", " nl", "nl-", "[nl]"], "NL"),
        (&["🇩🇪", "germany", "frankfurt", "герман", "франкфурт", " de", "de-", "[de]"], "DE"),
        (&["🇫🇮", "finland", "helsinki", "финлянд", "хельсинки", " fi", "fi-", "[fi]"], "FI"),
        (&["🇸🇬", "singapore", "сингапур", " sg", "sg-", "[sg]"], "SG"),
        (&["🇺🇸", "united states", "usa", "new york", "dallas", "сша", " us", "us-", "[us]"], "US"),
        (&["🇬🇧", "united kingdom", "london", "великобрит", "лондон", " uk", " gb", "gb-"], "GB"),
        (&["🇯🇵", "japan", "tokyo", "япон", "токио", " jp", "jp-"], "JP"),
        (&["🇸🇪", "sweden", "stockholm", "швец", "стокгольм", " se", "se-"], "SE"),
        (&["🇫🇷", "france", "paris", "франц", "париж", " fr", "fr-"], "FR"),
        (&["🇵🇱", "poland", "warsaw", "польш", "варшав", " pl", "pl-"], "PL"),
        (&["🇹🇷", "turkey", "istanbul", "турц", "стамбул", " tr", "tr-"], "TR"),
        (&["🇭🇰", "hong kong", "гонконг", " hk", "hk-"], "HK"),
        (&["🇱🇻", "latvia", "riga", "латв", "рига", " lv", "lv-"], "LV"),
        (&["🇪🇪", "estonia", "tallinn", "эстон", "таллин", " ee", "ee-"], "EE"),
        (&["🇨🇭", "switzerland", "zurich", "швейцар", "цюрих", " ch", "ch-"], "CH"),
        (&["🇦🇹", "austria", "vienna", "австр", "вена", " at", "at-"], "AT"),
        (&["🇨🇦", "canada", "toronto", "канад", " ca", "ca-"], "CA"),
        (&["🇻🇳", "vietnam", "hanoi", "вьетнам", " vn", "vn-"], "VN"),
        (&["🇷🇺", "russia", "moscow", "росс", "москв", " ru", "ru-"], "RU"),
    ];
    let padded = format!(" {lower} ");
    for (needles, code) in rules {
        if needles.iter().any(|n| padded.contains(n) || name.contains(n)) {
            return (*code).to_string();
        }
    }
    "GL".to_string()
}

/// uTLS fingerprints accepted by sing-box 1.14.6 (`sing-box check` rejects everything else,
/// e.g. Xray's `randomizednoalpn` or `firefox_auto`, with `unknown uTLS fingerprint`).
const SINGBOX_UTLS_FINGERPRINTS: &[&str] = &[
    "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized",
];

/// Shadowsocks methods implemented by sing-box 1.14.6 (verified with `sing-box check`).
const SINGBOX_SS_METHODS: &[&str] = &[
    "none",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
];

/// SIP003 plugins built into sing-box (anything else fails with `plugin not found`).
const SINGBOX_SS_PLUGINS: &[&str] = &["obfs-local", "v2ray-plugin"];

const SINGBOX_VMESS_SECURITY: &[&str] = &["auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"];
const SINGBOX_TUIC_CONGESTION: &[&str] = &["cubic", "new_reno", "bbr"];
const SINGBOX_TRANSPORTS: &[&str] = &["ws", "grpc", "httpupgrade", "http", "quic"];
const VLESS_FLOW_VISION: &str = "xtls-rprx-vision";

fn normalize_fingerprint(fp: &str) -> String {
    let f = fp.trim().to_ascii_lowercase();
    if f.starts_with("randomized") {
        return "randomized".to_string();
    }
    if SINGBOX_UTLS_FINGERPRINTS.contains(&f.as_str()) {
        f
    } else {
        // chrome_pq / chrome_psk / chrome_120 / unknown -> plain chrome
        "chrome".to_string()
    }
}

/// `fp=` query value -> optional uTLS fingerprint (`none`/empty disables uTLS).
fn parse_fingerprint(val: Option<&String>) -> Option<String> {
    val.map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
        .map(normalize_fingerprint)
}

fn normalize_ss_method(method: &str) -> String {
    let m = method.trim().to_ascii_lowercase();
    match m.as_str() {
        // Xray / Clash aliases
        "chacha20-poly1305" => "chacha20-ietf-poly1305".to_string(),
        "xchacha20-poly1305" => "xchacha20-ietf-poly1305".to_string(),
        "plain" => "none".to_string(),
        _ => m,
    }
}

fn normalize_ss_plugin(name: &str) -> String {
    match name.trim() {
        "simple-obfs" | "obfs" => "obfs-local".to_string(),
        other => other.to_string(),
    }
}

/// Re-encodes a base64 key in the standard alphabet with padding if it decodes to `len` bytes.
fn normalize_std_b64_key(key: &str, len: usize) -> String {
    match decode_base64_flex(key) {
        Ok(bytes) if bytes.len() == len => STANDARD.encode(bytes),
        _ => key.trim().to_string(),
    }
}

/// REALITY public keys are raw-url base64 (no padding) in sing-box; panels sometimes emit std/padded.
fn normalize_reality_public_key(key: &str) -> String {
    key.trim().trim_end_matches('=').replace('+', "-").replace('/', "_")
}

fn decode_key_len(key: &str) -> Option<usize> {
    decode_base64_flex(key).ok().map(|b| b.len())
}

fn ss2022_key_len(method: &str) -> Option<usize> {
    match method {
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
        _ => None,
    }
}

fn normalize_tls(mut tls: TlsConfig) -> TlsConfig {
    if let Some(fp) = tls.utls_fingerprint.take() {
        tls.utls_fingerprint = Some(normalize_fingerprint(&fp));
    }
    if let Some(pbk) = tls.reality_public_key.take() {
        tls.reality_public_key = Some(normalize_reality_public_key(&pbk));
        // sing-box requires uTLS for REALITY clients ("uTLS is required by reality client")
        if tls.utls_fingerprint.is_none() {
            tls.utls_fingerprint = Some("chrome".into());
        }
        tls.enabled = true;
    }
    if let Some(sid) = tls.reality_short_id.take() {
        tls.reality_short_id = Some(sid.trim().to_ascii_lowercase());
    }
    tls.ech_config = tls.ech_config.take().and_then(|e| {
        // keep only the base64 body (PEM armour is re-added by the generator)
        let body: String = e
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("-----"))
            .collect();
        decode_base64_flex(&body).ok().map(|_| body)
    });
    tls
}

/// Normalizes values that sing-box would reject but that have an obvious, lossless equivalent
/// (Xray aliases, padded keys, `flow=none`, reversed port ranges, ...). Idempotent.
pub fn normalize_server(mut srv: VpnServerConfig) -> VpnServerConfig {
    srv.host = srv.host.trim().trim_start_matches('[').trim_end_matches(']').to_string();
    srv.protocol = match srv.protocol {
        VpnProtocol::Vless {
            uuid,
            flow,
            packet_encoding,
            tls,
            transport,
        } => {
            let tls = normalize_tls(tls);
            let flow = flow
                .map(|f| f.trim().to_ascii_lowercase())
                .filter(|f| !f.is_empty() && f != "none")
                .map(|f| if f == "xtls-rprx-vision-udp443" { VLESS_FLOW_VISION.to_string() } else { f })
                // Vision only works on raw TCP + TLS/REALITY; Xray ignores it elsewhere.
                .filter(|f| f != VLESS_FLOW_VISION || (transport.is_none() && tls.enabled));
            let packet_encoding = packet_encoding
                .map(|p| p.trim().to_ascii_lowercase())
                .filter(|p| p == "xudp" || p == "packetaddr");
            VpnProtocol::Vless {
                uuid: uuid.trim().to_string(),
                flow,
                packet_encoding,
                tls,
                transport,
            }
        }
        VpnProtocol::Vmess {
            uuid,
            alter_id,
            security,
            tls,
            transport,
        } => {
            let sec = security.trim().to_ascii_lowercase();
            VpnProtocol::Vmess {
                uuid: uuid.trim().to_string(),
                alter_id,
                security: if SINGBOX_VMESS_SECURITY.contains(&sec.as_str()) { sec } else { "auto".into() },
                tls: normalize_tls(tls),
                transport,
            }
        }
        VpnProtocol::Trojan {
            password,
            tls,
            transport,
        } => VpnProtocol::Trojan {
            password,
            tls: normalize_tls(tls),
            transport,
        },
        VpnProtocol::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
        } => {
            let method = normalize_ss_method(&method);
            let password = match ss2022_key_len(&method) {
                Some(len) => password
                    .split(':')
                    .map(|k| normalize_std_b64_key(k, len))
                    .collect::<Vec<_>>()
                    .join(":"),
                None => password,
            };
            VpnProtocol::Shadowsocks {
                method,
                password,
                plugin: plugin.map(|p| normalize_ss_plugin(&p)).filter(|p| !p.is_empty()),
                plugin_opts: plugin_opts.filter(|o| !o.trim().is_empty()),
            }
        }
        VpnProtocol::Hysteria2 {
            password,
            server_ports,
            obfs_type,
            obfs_password,
            up_mbps,
            down_mbps,
            tls,
            pin_sha256_warning,
        } => {
            let mut tls = normalize_tls(tls);
            tls.enabled = true;
            VpnProtocol::Hysteria2 {
                password,
                server_ports: convert_mport_to_singbox(&server_ports.join(",")),
                obfs_type: obfs_type.map(|o| o.trim().to_ascii_lowercase()).filter(|o| !o.is_empty() && o != "none"),
                obfs_password,
                up_mbps,
                down_mbps,
                tls,
                pin_sha256_warning,
            }
        }
        VpnProtocol::Tuic {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
            zero_rtt_handshake,
            tls,
        } => {
            let cc = congestion_control.trim().to_ascii_lowercase().replace("newreno", "new_reno");
            let relay = udp_relay_mode.trim().to_ascii_lowercase();
            let mut tls = normalize_tls(tls);
            tls.enabled = true;
            VpnProtocol::Tuic {
                uuid: uuid.trim().to_string(),
                password,
                congestion_control: if SINGBOX_TUIC_CONGESTION.contains(&cc.as_str()) { cc } else { "cubic".into() },
                udp_relay_mode: if relay == "quic" { relay } else { "native".into() },
                zero_rtt_handshake,
                tls,
            }
        }
        VpnProtocol::Wireguard {
            private_key,
            public_key,
            pre_shared_key,
            addresses,
            mtu,
            reserved,
        } => VpnProtocol::Wireguard {
            private_key: normalize_std_b64_key(&private_key, 32),
            public_key: normalize_std_b64_key(&public_key, 32),
            pre_shared_key: pre_shared_key
                .filter(|k| !k.trim().is_empty())
                .map(|k| normalize_std_b64_key(&k, 32)),
            addresses,
            mtu: if mtu < 576 { 1408 } else { mtu },
            reserved,
        },
    };
    srv
}

fn compat_err(srv: &VpnServerConfig, what: &str) -> VpnParseError {
    VpnParseError::Invalid(format!("server '{}' is not usable with sing-box: {what}", srv.name))
}

fn check_tls_compat(srv: &VpnServerConfig, tls: &TlsConfig) -> Result<(), VpnParseError> {
    if let Some(pbk) = &tls.reality_public_key {
        let ok = URL_SAFE_NO_PAD.decode(pbk).map(|b| b.len() == 32).unwrap_or(false);
        if !ok {
            return Err(compat_err(srv, "invalid REALITY public key"));
        }
        let sid = tls.reality_short_id.as_deref().unwrap_or("");
        let sid_ok = sid.len() <= 16 && sid.len() % 2 == 0 && sid.chars().all(|c| c.is_ascii_hexdigit());
        if !sid_ok {
            return Err(compat_err(srv, "invalid REALITY short id"));
        }
    }
    Ok(())
}

fn check_transport_compat(srv: &VpnServerConfig, tr: &Option<TransportConfig>) -> Result<(), VpnParseError> {
    match tr {
        Some(t) if !SINGBOX_TRANSPORTS.contains(&t.kind.as_str()) => {
            Err(VpnParseError::UnsupportedTransport(format!("{} ({})", t.kind, srv.name)))
        }
        _ => Ok(()),
    }
}

/// Verifies that `sing-box check` would accept this (normalized) server. Each rule here mirrors a
/// fatal error observed from the real sing-box 1.14.6 binary, so a single bad entry from a
/// subscription can be skipped instead of making sing-box refuse the whole config.
pub fn check_singbox_compat(srv: &VpnServerConfig) -> Result<(), VpnParseError> {
    if srv.host.trim().is_empty() {
        return Err(compat_err(srv, "empty host"));
    }
    let hy2_hopping = matches!(&srv.protocol, VpnProtocol::Hysteria2 { server_ports, .. } if !server_ports.is_empty());
    if srv.port == 0 && !hy2_hopping {
        return Err(compat_err(srv, "port 0"));
    }
    match &srv.protocol {
        VpnProtocol::Vless {
            uuid,
            flow,
            packet_encoding,
            tls,
            transport,
        } => {
            if uuid.is_empty() {
                return Err(compat_err(srv, "empty uuid"));
            }
            if let Some(f) = flow {
                if f != VLESS_FLOW_VISION {
                    return Err(compat_err(srv, &format!("unsupported flow {f}")));
                }
            }
            if let Some(p) = packet_encoding {
                if p != "xudp" && p != "packetaddr" {
                    return Err(compat_err(srv, "unknown packet encoding"));
                }
            }
            check_tls_compat(srv, tls)?;
            check_transport_compat(srv, transport)
        }
        VpnProtocol::Vmess {
            uuid,
            security,
            tls,
            transport,
            ..
        } => {
            if uuid.is_empty() {
                return Err(compat_err(srv, "empty uuid"));
            }
            if !SINGBOX_VMESS_SECURITY.contains(&security.as_str()) {
                return Err(compat_err(srv, "unsupported vmess security"));
            }
            check_tls_compat(srv, tls)?;
            check_transport_compat(srv, transport)
        }
        VpnProtocol::Trojan {
            password,
            tls,
            transport,
        } => {
            if password.is_empty() {
                return Err(compat_err(srv, "empty password"));
            }
            check_tls_compat(srv, tls)?;
            check_transport_compat(srv, transport)
        }
        VpnProtocol::Shadowsocks {
            method,
            password,
            plugin,
            ..
        } => {
            if !SINGBOX_SS_METHODS.contains(&method.as_str()) {
                return Err(compat_err(srv, &format!("unsupported shadowsocks method {method}")));
            }
            if let Some(len) = ss2022_key_len(method) {
                if !password.split(':').all(|k| decode_key_len(k) == Some(len)) {
                    return Err(compat_err(srv, "invalid shadowsocks 2022 key"));
                }
            } else if password.is_empty() && method != "none" {
                return Err(compat_err(srv, "empty password"));
            }
            if let Some(p) = plugin {
                if !SINGBOX_SS_PLUGINS.contains(&p.as_str()) {
                    return Err(VpnParseError::UnsupportedTransport(format!("shadowsocks plugin {p}")));
                }
            }
            Ok(())
        }
        VpnProtocol::Hysteria2 {
            server_ports,
            obfs_type,
            obfs_password,
            ..
        } => {
            for r in server_ports {
                let ok = r
                    .split_once(':')
                    .and_then(|(a, b)| Some((a.parse::<u16>().ok()?, b.parse::<u16>().ok()?)))
                    .map(|(a, b)| a > 0 && a <= b)
                    .unwrap_or(false);
                if !ok {
                    return Err(compat_err(srv, "bad hysteria2 port range"));
                }
            }
            match obfs_type.as_deref() {
                None => Ok(()),
                Some("salamander") if obfs_password.as_deref().map(|p| !p.is_empty()).unwrap_or(false) => Ok(()),
                Some(_) => Err(compat_err(srv, "unsupported hysteria2 obfs")),
            }
        }
        VpnProtocol::Tuic {
            uuid,
            congestion_control,
            udp_relay_mode,
            ..
        } => {
            if uuid.is_empty() {
                return Err(compat_err(srv, "empty uuid"));
            }
            if !SINGBOX_TUIC_CONGESTION.contains(&congestion_control.as_str())
                || !(udp_relay_mode == "native" || udp_relay_mode == "quic")
            {
                return Err(compat_err(srv, "unsupported tuic option"));
            }
            Ok(())
        }
        VpnProtocol::Wireguard {
            private_key,
            public_key,
            pre_shared_key,
            addresses,
            ..
        } => {
            let key_ok = |k: &str| STANDARD.decode(k).map(|b| b.len() == 32).unwrap_or(false);
            if !key_ok(private_key) || !key_ok(public_key) || !pre_shared_key.as_deref().map(key_ok).unwrap_or(true) {
                return Err(compat_err(srv, "invalid wireguard key"));
            }
            let addr_ok = |a: &String| {
                a.split_once('/')
                    .map(|(ip, len)| ip.parse::<std::net::IpAddr>().is_ok() && len.parse::<u8>().is_ok())
                    .unwrap_or(false)
            };
            if addresses.is_empty() || !addresses.iter().all(addr_ok) {
                return Err(compat_err(srv, "invalid wireguard address"));
            }
            Ok(())
        }
    }
}

fn parse_query_map(url: &Url) -> BTreeMap<String, String> {
    url.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect()
}

fn parse_bool(val: Option<&String>) -> bool {
    matches!(
        val.map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("1") | Some("true") | Some("yes")
    )
}

fn parse_alpn(val: Option<&String>) -> Vec<String> {
    val.map(|s| {
        s.split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

fn clean_host(raw: &str) -> Result<String, VpnParseError> {
    let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty() {
        return Err(VpnParseError::Invalid("missing server host".into()));
    }
    Ok(trimmed.to_string())
}

fn parse_transport_from_query(
    net_type: &str,
    q: &BTreeMap<String, String>,
) -> Result<Option<TransportConfig>, VpnParseError> {
    let t = net_type.trim().to_ascii_lowercase();
    match t.as_str() {
        "" | "tcp" | "raw" => {
            if q.get("headertype").map(|s| s.eq_ignore_ascii_case("http")).unwrap_or(false) {
                Ok(Some(TransportConfig {
                    kind: "http".into(),
                    path: q.get("path").cloned(),
                    host: q.get("host").cloned(),
                    service_name: None,
                    max_early_data: None,
                    early_data_header_name: None,
                }))
            } else {
                Ok(None)
            }
        }
        "xhttp" | "splithttp" | "kcp" | "mkcp" => Err(VpnParseError::UnsupportedTransport(t)),
        "ws" => {
            let raw_path = q.get("path").cloned().unwrap_or_else(|| "/".to_string());
            let (clean_path, ed) = extract_ws_early_data(&raw_path);
            Ok(Some(TransportConfig {
                kind: "ws".into(),
                path: Some(clean_path),
                host: q.get("host").cloned(),
                service_name: None,
                max_early_data: ed,
                early_data_header_name: ed.map(|_| "Sec-WebSocket-Protocol".into()),
            }))
        }
        "grpc" => Ok(Some(TransportConfig {
            kind: "grpc".into(),
            path: None,
            host: None,
            service_name: q.get("servicename").or_else(|| q.get("path")).cloned(),
            max_early_data: None,
            early_data_header_name: None,
        })),
        "httpupgrade" => Ok(Some(TransportConfig {
            kind: "httpupgrade".into(),
            path: q.get("path").cloned(),
            host: q.get("host").cloned(),
            service_name: None,
            max_early_data: None,
            early_data_header_name: None,
        })),
        "h2" | "http" => Ok(Some(TransportConfig {
            kind: "http".into(),
            path: q.get("path").cloned(),
            host: q.get("host").cloned(),
            service_name: None,
            max_early_data: None,
            early_data_header_name: None,
        })),
        "quic" => Ok(Some(TransportConfig {
            kind: "quic".into(),
            path: None,
            host: None,
            service_name: None,
            max_early_data: None,
            early_data_header_name: None,
        })),
        other => Err(VpnParseError::UnsupportedTransport(other.to_string())),
    }
}

fn extract_ws_early_data(path: &str) -> (String, Option<u32>) {
    if let Some((base, query)) = path.split_once('?') {
        let mut ed = None;
        let mut kept = Vec::new();
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("ed") {
                    if let Ok(n) = v.parse::<u32>() {
                        ed = Some(n);
                        continue;
                    }
                }
            }
            if !pair.is_empty() {
                kept.push(pair);
            }
        }
        let rebuilt = if kept.is_empty() {
            base.to_string()
        } else {
            format!("{}?{}", base, kept.join("&"))
        };
        (rebuilt, ed)
    } else {
        (path.to_string(), None)
    }
}

/// Unwraps `reopen://import?url=...` and `happ://add/...` deep links.
pub fn unwrap_deep_link(raw: &str) -> Result<String, VpnParseError> {
    let cleaned = clean_input(raw);
    let lower = cleaned.to_ascii_lowercase();
    if lower.starts_with("happ://crypt") {
        return Err(VpnParseError::EncryptedHappFormat);
    }
    if let Some(rest) = cleaned.strip_prefix("happ://add/").or_else(|| cleaned.strip_prefix("HAPP://add/")) {
        return Ok(percent_decode(rest));
    }
    if lower.starts_with("happ://") {
        return Err(VpnParseError::EncryptedHappFormat);
    }
    if lower.starts_with("reopen://import") {
        let url = Url::parse(&cleaned)
            .map_err(|e| VpnParseError::Invalid(format!("bad deep link: {e}")))?;
        for (k, v) in url.query_pairs() {
            if k == "url" {
                return Ok(v.into_owned());
            }
        }
        return Err(VpnParseError::Invalid("missing url parameter in deep link".into()));
    }
    Ok(cleaned)
}

/// Parses a single VPN URI (`vless`, `vmess`, `trojan`, `ss`, `hysteria2`/`hy2`, `tuic`, `wireguard`).
///
/// The result is normalized for sing-box (see [`normalize_server`]) but not rejected for bad key
/// material; call [`check_singbox_compat`] for that (subscription parsing does it automatically).
pub fn parse_vpn_uri(raw: &str) -> Result<VpnServerConfig, VpnParseError> {
    parse_vpn_uri_raw(raw).map(normalize_server)
}

fn parse_vpn_uri_raw(raw: &str) -> Result<VpnServerConfig, VpnParseError> {
    let cleaned = unwrap_deep_link(raw)?;
    let lower = cleaned.to_ascii_lowercase();
    if lower.starts_with("vless://") {
        parse_vless(&cleaned)
    } else if lower.starts_with("vmess://") {
        parse_vmess(&cleaned)
    } else if lower.starts_with("trojan://") {
        parse_trojan(&cleaned)
    } else if lower.starts_with("ss://") {
        parse_shadowsocks(&cleaned)
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        parse_hysteria2(&cleaned)
    } else if lower.starts_with("tuic://") {
        parse_tuic(&cleaned)
    } else if lower.starts_with("wireguard://") || lower.starts_with("wg://") {
        parse_wireguard(&cleaned)
    } else {
        Err(VpnParseError::Invalid("unsupported or unrecognized URI scheme".into()))
    }
}

fn parse_vless(uri: &str) -> Result<VpnServerConfig, VpnParseError> {
    let url = Url::parse(uri).map_err(|e| VpnParseError::Invalid(format!("vless url: {e}")))?;
    let uuid = percent_decode(url.username());
    if uuid.is_empty() {
        return Err(VpnParseError::Invalid("vless missing uuid".into()));
    }
    let host = clean_host(url.host_str().unwrap_or(""))?;
    let port = url.port().unwrap_or(443);
    let q = parse_query_map(&url);
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| host.clone());

    let net_type = q.get("type").map(String::as_str).unwrap_or("tcp");
    let transport = parse_transport_from_query(net_type, &q)?;
    let sec = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "none".into());

    let mut tls = TlsConfig::default();
    if sec == "tls" || sec == "reality" {
        tls.enabled = true;
        tls.server_name = q.get("sni").cloned().filter(|s| !s.is_empty()).or_else(|| Some(host.clone()));
        tls.alpn = parse_alpn(q.get("alpn"));
        tls.insecure = sec == "tls" && (parse_bool(q.get("allowinsecure")) || parse_bool(q.get("insecure")));
        tls.utls_fingerprint = parse_fingerprint(q.get("fp"));
        if sec == "reality" {
            let pbk = q
                .get("pbk")
                .cloned()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| VpnParseError::Invalid("vless reality missing pbk".into()))?;
            tls.reality_public_key = Some(pbk);
            tls.reality_short_id = Some(q.get("sid").cloned().unwrap_or_default());
            if tls.utls_fingerprint.is_none() {
                tls.utls_fingerprint = Some("chrome".into());
            }
        }
    }

    let flow = q.get("flow").filter(|s| !s.is_empty()).map(|f| {
        if f.eq_ignore_ascii_case("xtls-rprx-vision-udp443") {
            "xtls-rprx-vision".to_string()
        } else {
            f.clone()
        }
    });
    let packet_encoding = q.get("packetencoding").cloned().filter(|s| !s.is_empty());

    let id = make_server_id("vless", &host, port, &remark);
    Ok(VpnServerConfig {
        id,
        country_code: guess_country_code(&remark),
        name: remark,
        host,
        port,
        protocol: VpnProtocol::Vless {
            uuid,
            flow,
            packet_encoding,
            tls,
            transport,
        },
    })
}

fn json_val_to_u16(v: Option<&serde_json::Value>, default: u16) -> Result<u16, VpnParseError> {
    match v {
        None | Some(serde_json::Value::Null) => Ok(default),
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|x| u16::try_from(x).ok())
            .ok_or_else(|| VpnParseError::Invalid("vmess port/aid out of range".into())),
        Some(serde_json::Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(default)
            } else {
                t.parse::<u16>()
                    .map_err(|_| VpnParseError::Invalid("vmess invalid numeric string".into()))
            }
        }
        _ => Err(VpnParseError::Invalid("vmess invalid port/aid type".into())),
    }
}

fn parse_vmess(uri: &str) -> Result<VpnServerConfig, VpnParseError> {
    let payload = uri
        .get(8..)
        .ok_or_else(|| VpnParseError::Invalid("empty vmess".into()))?
        .trim();
    let decoded = decode_base64_flex(payload)?;
    let v: serde_json::Value = serde_json::from_slice(&decoded)
        .map_err(|e| VpnParseError::Invalid(format!("vmess json: {e}")))?;

    let host = clean_host(v.get("add").and_then(|x| x.as_str()).unwrap_or(""))?;
    let port = json_val_to_u16(v.get("port"), 443)?;
    if port == 0 {
        return Err(VpnParseError::Invalid("vmess port cannot be 0".into()));
    }
    let uuid = v
        .get("id")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VpnParseError::Invalid("vmess missing id".into()))?;
    let alter_id = json_val_to_u16(v.get("aid"), 0)?;
    let security = v
        .get("scy")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("auto")
        .to_string();
    let remark = v
        .get("ps")
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| host.clone());

    let mut q = BTreeMap::new();
    if let Some(h) = v.get("host").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
        q.insert("host".into(), h.to_string());
    }
    if let Some(p) = v.get("path").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
        q.insert("path".into(), p.to_string());
    }
    if let Some(t) = v.get("type").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
        q.insert("headertype".into(), t.to_string());
    }
    let net = v.get("net").and_then(|x| x.as_str()).unwrap_or("tcp");
    let transport = parse_transport_from_query(net, &q)?;

    let mut tls = TlsConfig::default();
    if v.get("tls").and_then(|x| x.as_str()).map(|s| s.eq_ignore_ascii_case("tls")).unwrap_or(false) {
        tls.enabled = true;
        tls.server_name = v
            .get("sni")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .or_else(|| v.get("host").and_then(|x| x.as_str()).filter(|s| !s.is_empty()))
            .map(|s| s.to_string())
            .or_else(|| Some(host.clone()));
        if let Some(alpn) = v.get("alpn").and_then(|x| x.as_str()) {
            tls.alpn = parse_alpn(Some(&alpn.to_string()));
        }
        tls.utls_fingerprint = parse_fingerprint(v.get("fp").and_then(|x| x.as_str()).map(String::from).as_ref());
    }

    let id = make_server_id("vmess", &host, port, &remark);
    Ok(VpnServerConfig {
        id,
        country_code: guess_country_code(&remark),
        name: remark,
        host,
        port,
        protocol: VpnProtocol::Vmess {
            uuid,
            alter_id,
            security,
            tls,
            transport,
        },
    })
}

fn parse_trojan(uri: &str) -> Result<VpnServerConfig, VpnParseError> {
    let url = Url::parse(uri).map_err(|e| VpnParseError::Invalid(format!("trojan url: {e}")))?;
    let password = percent_decode(url.username());
    if password.is_empty() {
        return Err(VpnParseError::Invalid("trojan missing password".into()));
    }
    let host = clean_host(url.host_str().unwrap_or(""))?;
    let port = url.port().unwrap_or(443);
    let q = parse_query_map(&url);
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| host.clone());

    let net = q.get("type").map(String::as_str).unwrap_or("tcp");
    let transport = parse_transport_from_query(net, &q)?;
    let sec = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_else(|| "tls".into());

    let mut tls = TlsConfig::default();
    if sec != "none" {
        tls.enabled = true;
        tls.server_name = q
            .get("sni")
            .or_else(|| q.get("peer"))
            .cloned()
            .filter(|s| !s.is_empty())
            .or_else(|| Some(host.clone()));
        tls.alpn = parse_alpn(q.get("alpn"));
        tls.insecure = sec != "reality" && (parse_bool(q.get("allowinsecure")) || parse_bool(q.get("insecure")));
        tls.utls_fingerprint = parse_fingerprint(q.get("fp"));
        if sec == "reality" {
            if let Some(pbk) = q.get("pbk").cloned().filter(|s| !s.is_empty()) {
                tls.reality_public_key = Some(pbk);
                tls.reality_short_id = Some(q.get("sid").cloned().unwrap_or_default());
                if tls.utls_fingerprint.is_none() {
                    tls.utls_fingerprint = Some("chrome".into());
                }
            }
        }
    }

    let id = make_server_id("trojan", &host, port, &remark);
    Ok(VpnServerConfig {
        id,
        country_code: guess_country_code(&remark),
        name: remark,
        host,
        port,
        protocol: VpnProtocol::Trojan {
            password,
            tls,
            transport,
        },
    })
}

fn split_host_port(hostport: &str) -> Result<(String, u16), VpnParseError> {
    let trimmed = hostport.trim().trim_end_matches('/');
    if trimmed.starts_with('[') {
        let end = trimmed
            .find(']')
            .ok_or_else(|| VpnParseError::Invalid("unclosed IPv6 bracket".into()))?;
        let host = clean_host(&trimmed[1..end])?;
        let port_str = trimmed[end + 1..]
            .strip_prefix(':')
            .ok_or_else(|| VpnParseError::Invalid("missing port after IPv6 host".into()))?;
        let port = port_str
            .parse::<u16>()
            .map_err(|_| VpnParseError::Invalid("invalid IPv6 port".into()))?;
        Ok((host, port))
    } else {
        let (h, p) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| VpnParseError::Invalid("missing host:port".into()))?;
        let host = clean_host(h)?;
        let port = p
            .parse::<u16>()
            .map_err(|_| VpnParseError::Invalid("invalid port".into()))?;
        Ok((host, port))
    }
}

fn parse_shadowsocks(uri: &str) -> Result<VpnServerConfig, VpnParseError> {
    let rest = uri
        .get(5..)
        .ok_or_else(|| VpnParseError::Invalid("empty ss uri".into()))?;
    let (without_frag, frag) = match rest.split_once('#') {
        Some((l, r)) => (l, Some(percent_decode(r))),
        None => (rest, None),
    };
    let (main_part, query_part) = match without_frag.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (without_frag, None),
    };

    let (method, password, host, port) = if let Some((userinfo, hostport)) = main_part.rsplit_once('@') {
        let (host, port) = split_host_port(hostport)?;
        if let Some((m, p)) = userinfo.split_once(':') {
            // SIP022 (SS-2022) plaintext method:password
            (percent_decode(m), percent_decode(p), host, port)
        } else {
            // SIP002 base64url(method:password)
            let decoded = String::from_utf8(decode_base64_flex(userinfo)?)
                .map_err(|_| VpnParseError::Invalid("ss userinfo utf8".into()))?;
            let (m, p) = decoded
                .split_once(':')
                .ok_or_else(|| VpnParseError::Invalid("ss userinfo missing colon".into()))?;
            (m.to_string(), p.to_string(), host, port)
        }
    } else {
        // Legacy full-base64: ss://base64(method:password@host:port)
        let decoded = String::from_utf8(decode_base64_flex(main_part)?)
            .map_err(|_| VpnParseError::Invalid("legacy ss utf8".into()))?;
        let (creds, hostport) = decoded
            .rsplit_once('@')
            .ok_or_else(|| VpnParseError::Invalid("legacy ss missing @".into()))?;
        let (m, p) = creds
            .split_once(':')
            .ok_or_else(|| VpnParseError::Invalid("legacy ss missing method:password".into()))?;
        let (host, port) = split_host_port(hostport)?;
        (m.to_string(), p.to_string(), host, port)
    };

    if method.is_empty() || password.is_empty() {
        return Err(VpnParseError::Invalid("ss missing method or password".into()));
    }

    let mut plugin = None;
    let mut plugin_opts = None;
    if let Some(qs) = query_part {
        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k.eq_ignore_ascii_case("plugin") {
                    let dec = percent_decode(v);
                    if let Some((p_name, opts)) = dec.split_once(';') {
                        let norm = if p_name == "simple-obfs" {
                            "obfs-local".to_string()
                        } else {
                            p_name.to_string()
                        };
                        plugin = Some(norm);
                        plugin_opts = Some(opts.to_string());
                    } else if !dec.is_empty() {
                        plugin = Some(dec);
                    }
                }
            }
        }
    }

    let remark = frag
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| host.clone());
    let id = make_server_id("ss", &host, port, &remark);
    Ok(VpnServerConfig {
        id,
        country_code: guess_country_code(&remark),
        name: remark,
        host,
        port,
        protocol: VpnProtocol::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
        },
    })
}

/// `443,5000-6000` (or already-converted `5000:6000`) -> sing-box `["443:443", "5000:6000"]`.
/// Reversed ranges are swapped, port 0 and duplicates / ports inside another range are dropped.
fn convert_mport_to_singbox(mport: &str) -> Vec<String> {
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for part in mport.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        let parsed = match t.split_once(['-', ':']) {
            Some((a, b)) => a.trim().parse::<u16>().ok().zip(b.trim().parse::<u16>().ok()),
            None => t.parse::<u16>().ok().map(|p| (p, p)),
        };
        if let Some((a, b)) = parsed {
            let (start, end) = if a <= b { (a, b) } else { (b, a) };
            if start == 0 {
                continue;
            }
            if !ranges.iter().any(|&(s, e)| s <= start && end <= e) {
                ranges.retain(|&(s, e)| !(start <= s && e <= end));
                ranges.push((start, end));
            }
        }
    }
    ranges.into_iter().map(|(s, e)| format!("{s}:{e}")).collect()
}

fn parse_hysteria2(uri: &str) -> Result<VpnServerConfig, VpnParseError> {
    // Normalize hy2:// -> hysteria2:// and handle comma mport in authority (host:443,5000-6000)
    let normalized = if uri.to_ascii_lowercase().starts_with("hy2://") {
        format!("hysteria2://{}", &uri[6..])
    } else {
        uri.to_string()
    };

    // Extract an optional multi-port spec from the authority before Url::parse
    // (official URI format: `host:443,5000-6000` or `host:20000-30000`).
    let mut inline_mports: Option<String> = None;
    let parse_target = if let Some(after_scheme) = normalized.strip_prefix("hysteria2://") {
        let auth_end = after_scheme
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(after_scheme.len());
        let auth = &after_scheme[..auth_end];
        let rest = &after_scheme[auth_end..];
        let host_start = auth.rfind('@').map(|i| i + 1).unwrap_or(0);
        let hostport = &auth[host_start..];
        let port_sep = if hostport.starts_with('[') {
            hostport.find("]:").map(|i| i + 1)
        } else {
            hostport.rfind(':')
        };
        match port_sep {
            Some(sep) if hostport[sep + 1..].contains([',', '-']) => {
                let spec = &hostport[sep + 1..];
                let first = spec
                    .split([',', '-'])
                    .next()
                    .and_then(|p| p.trim().parse::<u16>().ok())
                    .ok_or_else(|| VpnParseError::Invalid("hysteria2 bad port list".into()))?;
                inline_mports = Some(spec.to_string());
                format!(
                    "hysteria2://{}{}:{first}{rest}",
                    &auth[..host_start],
                    &hostport[..sep]
                )
            }
            _ => normalized,
        }
    } else {
        normalized
    };

    let url = Url::parse(&parse_target)
        .map_err(|e| VpnParseError::Invalid(format!("hysteria2 url: {e}")))?;
    let host = clean_host(url.host_str().unwrap_or(""))?;
    let port = url.port().unwrap_or(443);
    let password = match (url.username(), url.password()) {
        ("", None) => return Err(VpnParseError::Invalid("hysteria2 missing auth".into())),
        (u, Some(p)) => format!("{}:{}", percent_decode(u), percent_decode(p)),
        (u, None) => percent_decode(u),
    };
    let q = parse_query_map(&url);
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| host.clone());

    // With port hopping, sing-box's `server_ports` replaces `server_port`, so the base port is
    // kept in the set (otherwise `host:443,5000-6000` would silently lose 443).
    let mut server_ports = Vec::new();
    if let Some(mp) = inline_mports.or_else(|| q.get("mport").cloned().filter(|s| !s.trim().is_empty())) {
        server_ports = convert_mport_to_singbox(&format!("{port},{mp}"));
    }

    let obfs_type = q.get("obfs").cloned().filter(|s| !s.is_empty());
    let obfs_password = q.get("obfs-password").cloned().filter(|s| !s.is_empty());
    let up_mbps = q.get("up").or_else(|| q.get("upmbps")).and_then(|s| s.parse().ok());
    let down_mbps = q.get("down").or_else(|| q.get("downmbps")).and_then(|s| s.parse().ok());
    let pin_sha256_warning = q.contains_key("pinsha256");

    let tls = TlsConfig {
        enabled: true,
        server_name: q.get("sni").cloned().filter(|s| !s.is_empty()).or_else(|| Some(host.clone())),
        insecure: parse_bool(q.get("insecure")),
        alpn: parse_alpn(q.get("alpn")),
        ech_config: q.get("ech").cloned().filter(|s| !s.is_empty()),
        ..Default::default()
    };

    let id = make_server_id("hysteria2", &host, port, &remark);
    Ok(VpnServerConfig {
        id,
        country_code: guess_country_code(&remark),
        name: remark,
        host,
        port,
        protocol: VpnProtocol::Hysteria2 {
            password,
            server_ports,
            obfs_type,
            obfs_password,
            up_mbps,
            down_mbps,
            tls,
            pin_sha256_warning,
        },
    })
}

fn parse_tuic(uri: &str) -> Result<VpnServerConfig, VpnParseError> {
    let url = Url::parse(uri).map_err(|e| VpnParseError::Invalid(format!("tuic url: {e}")))?;
    let uuid = percent_decode(url.username());
    if uuid.is_empty() {
        return Err(VpnParseError::Invalid("tuic missing uuid".into()));
    }
    let password = url.password().map(percent_decode).unwrap_or_default();
    let host = clean_host(url.host_str().unwrap_or(""))?;
    let port = url.port().unwrap_or(443);
    let q = parse_query_map(&url);
    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| host.clone());

    let congestion_control = q
        .get("congestion_control")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "cubic".into());
    let udp_relay_mode = q
        .get("udp_relay_mode")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "native".into());
    let zero_rtt_handshake = parse_bool(q.get("reduce_rtt"));

    let tls = TlsConfig {
        enabled: true,
        server_name: q.get("sni").cloned().filter(|s| !s.is_empty()).or_else(|| Some(host.clone())),
        insecure: parse_bool(q.get("allow_insecure")) || parse_bool(q.get("insecure")),
        alpn: parse_alpn(q.get("alpn")),
        disable_sni: parse_bool(q.get("disable_sni")),
        ..Default::default()
    };

    let id = make_server_id("tuic", &host, port, &remark);
    Ok(VpnServerConfig {
        id,
        country_code: guess_country_code(&remark),
        name: remark,
        host,
        port,
        protocol: VpnProtocol::Tuic {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
            zero_rtt_handshake,
            tls,
        },
    })
}

fn parse_wg_reserved(raw: &str) -> Option<[u8; 3]> {
    let trimmed = raw.trim();
    if trimmed.contains(',') {
        let nums: Vec<u8> = trimmed
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect();
        if nums.len() == 3 {
            return Some([nums[0], nums[1], nums[2]]);
        }
    } else if let Ok(bytes) = decode_base64_flex(trimmed) {
        if bytes.len() == 3 {
            return Some([bytes[0], bytes[1], bytes[2]]);
        }
    }
    None
}

fn parse_wireguard(uri: &str) -> Result<VpnServerConfig, VpnParseError> {
    let normalized = if uri.to_ascii_lowercase().starts_with("wg://") {
        format!("wireguard://{}", &uri[5..])
    } else {
        uri.to_string()
    };
    let url = Url::parse(&normalized)
        .map_err(|e| VpnParseError::Invalid(format!("wireguard url: {e}")))?;
    let private_key = percent_decode(url.username());
    if private_key.is_empty() {
        return Err(VpnParseError::Invalid("wireguard missing private key".into()));
    }
    let host = clean_host(url.host_str().unwrap_or(""))?;
    let port = url.port().unwrap_or(51820);
    let q = parse_query_map(&url);
    let public_key = q
        .get("publickey")
        .cloned()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| VpnParseError::Invalid("wireguard missing publickey".into()))?;
    let pre_shared_key = q.get("presharedkey").cloned().filter(|s| !s.is_empty());
    let mtu = q.get("mtu").and_then(|s| s.parse::<u16>().ok()).unwrap_or(1408);
    let reserved = q.get("reserved").and_then(|s| parse_wg_reserved(s));

    let raw_addr = q.get("address").cloned().unwrap_or_else(|| "10.0.0.2/32".into());
    let addresses: Vec<String> = raw_addr
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|a| {
            if a.contains('/') {
                a.to_string()
            } else if a.contains(':') {
                format!("{a}/128")
            } else {
                format!("{a}/32")
            }
        })
        .collect();

    let remark = url
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| host.clone());

    let id = make_server_id("wireguard", &host, port, &remark);
    Ok(VpnServerConfig {
        id,
        country_code: guess_country_code(&remark),
        name: remark,
        host,
        port,
        protocol: VpnProtocol::Wireguard {
            private_key,
            public_key,
            pre_shared_key,
            addresses,
            mtu,
            reserved,
        },
    })
}

/// Parses HTTP subscription headers (`subscription-userinfo`, `profile-update-interval`, `profile-title`).
pub fn parse_subscription_headers(headers: &BTreeMap<String, String>) -> SubscriptionMeta {
    let mut meta = SubscriptionMeta::default();
    let lower_map: BTreeMap<String, &str> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
        .collect();

    if let Some(info) = lower_map.get("subscription-userinfo") {
        for part in info.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                match key.as_str() {
                    "upload" => meta.upload = val.parse::<u64>().ok(),
                    "download" => meta.download = val.parse::<u64>().ok(),
                    "total" => meta.total = val.parse::<u64>().ok(),
                    "expire" => {
                        if let Ok(ts) = val.parse::<i64>() {
                            if ts > 0 {
                                meta.expire_at = Utc.timestamp_opt(ts, 0).single();
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(interval) = lower_map.get("profile-update-interval") {
        if let Ok(h) = interval.trim().parse::<u32>() {
            meta.update_interval_hours = Some(h.clamp(1, 168));
        }
    }

    if let Some(title) = lower_map.get("profile-title") {
        let trimmed = title.trim();
        if let Some(b64) = trimmed
            .strip_prefix("base64:")
            .or_else(|| trimmed.strip_prefix("BASE64:"))
        {
            if let Ok(bytes) = decode_base64_flex(b64) {
                if let Ok(s) = String::from_utf8(bytes) {
                    meta.title = Some(s.trim().to_string());
                }
            }
        } else if !trimmed.is_empty() {
            meta.title = Some(trimmed.to_string());
        }
    }

    meta
}

/// Auto-detects and parses subscription bodies in order:
/// 1) sing-box JSON (`outbounds`/`endpoints`) -> 2) Clash/Mihomo YAML (`proxies:`) -> 3) plain URI list -> 4) base64 URI list.
///
/// Every server is normalized ([`normalize_server`]); entries that sing-box would refuse
/// ([`check_singbox_compat`]) are skipped so one bad entry cannot break the whole VPN, and
/// duplicate ids keep only the first entry (sing-box rejects duplicate outbound tags).
pub fn parse_subscription_body(raw: &str) -> Result<Vec<VpnServerConfig>, VpnParseError> {
    let cleaned = clean_input(raw);
    if cleaned.is_empty() {
        return Err(VpnParseError::Invalid("empty subscription body".into()));
    }
    let lower_head = cleaned.chars().take(64).collect::<String>().to_ascii_lowercase();
    if lower_head.contains("<!doctype html") || lower_head.contains("<html") {
        return Err(VpnParseError::HtmlResponse);
    }

    // 1. sing-box JSON
    if cleaned.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&cleaned) {
            let servers = usable_servers(extract_singbox_json_servers(&val));
            if !servers.is_empty() {
                return Ok(servers);
            }
        }
    }

    // 2. Clash / Mihomo YAML (`proxies:`)
    if cleaned.contains("proxies:") {
        if let Ok(yaml_val) = serde_yaml::from_str::<serde_yaml::Value>(&cleaned) {
            let servers = usable_servers(extract_clash_yaml_servers(&yaml_val));
            if !servers.is_empty() {
                return Ok(servers);
            }
        }
    }

    // 3. Plain URI list
    let plain = parse_uri_lines(&cleaned);
    if !plain.is_empty() {
        return Ok(plain);
    }

    // 4. Base64-encoded URI list
    if let Ok(bytes) = decode_base64_flex(&cleaned) {
        if let Ok(decoded_text) = String::from_utf8(bytes) {
            let decoded_servers = parse_uri_lines(&clean_input(&decoded_text));
            if !decoded_servers.is_empty() {
                return Ok(decoded_servers);
            }
        }
    }

    Err(VpnParseError::Invalid(
        "could not find any supported VPN servers in subscription".into(),
    ))
}

fn usable_servers(servers: Vec<VpnServerConfig>) -> Vec<VpnServerConfig> {
    let mut seen = std::collections::BTreeSet::new();
    servers
        .into_iter()
        .map(normalize_server)
        .filter(|s| check_singbox_compat(s).is_ok())
        .filter(|s| seen.insert(s.id.clone()))
        .collect()
}

fn parse_uri_lines(text: &str) -> Vec<VpnServerConfig> {
    usable_servers(
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|line| parse_vpn_uri(line).ok())
            .collect(),
    )
}

fn wg_addr_with_prefix(a: &str) -> String {
    let a = a.trim();
    if a.contains('/') {
        a.to_string()
    } else if a.contains(':') {
        format!("{a}/128")
    } else {
        format!("{a}/32")
    }
}

fn plain_transport(kind: &str) -> TransportConfig {
    TransportConfig {
        kind: kind.to_string(),
        path: None,
        host: None,
        service_name: None,
        max_early_data: None,
        early_data_header_name: None,
    }
}

// ----------------------------------------------------------------------------- sing-box JSON

fn json_str<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

/// A string, or the first string of an array (sing-box accepts both for `host` / headers).
fn json_str_or_first(v: Option<&serde_json::Value>) -> Option<String> {
    match v? {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(a) => a.first().and_then(|x| x.as_str()).map(String::from),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

fn json_port(v: Option<&serde_json::Value>) -> Option<u16> {
    v.and_then(|x| x.as_u64()).and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0)
}

fn json_tls(tls_val: Option<&serde_json::Value>) -> TlsConfig {
    let get = |k: &str| tls_val.and_then(|t| t.get(k));
    let reality = get("reality").filter(|r| r.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true));
    TlsConfig {
        enabled: get("enabled").and_then(|v| v.as_bool()).unwrap_or(false),
        server_name: get("server_name").and_then(|v| v.as_str()).map(String::from),
        insecure: get("insecure").and_then(|v| v.as_bool()).unwrap_or(false),
        alpn: get("alpn")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default(),
        utls_fingerprint: get("utls")
            .filter(|u| u.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false))
            .map(|u| u.get("fingerprint").and_then(|v| v.as_str()).unwrap_or("chrome"))
            .map(normalize_fingerprint),
        reality_public_key: reality.and_then(|r| json_str(r, "public_key")).map(String::from),
        reality_short_id: reality.and_then(|r| json_str(r, "short_id")).map(String::from),
        disable_sni: get("disable_sni").and_then(|v| v.as_bool()).unwrap_or(false),
        ech_config: get("ech")
            .and_then(|e| e.get("config"))
            .and_then(|c| c.as_array())
            .map(|lines| lines.iter().filter_map(|l| l.as_str()).collect::<Vec<_>>().join("\n"))
            .filter(|s| !s.is_empty()),
    }
}

fn json_transport(item: &serde_json::Value) -> Result<Option<TransportConfig>, VpnParseError> {
    let Some(t) = item.get("transport") else {
        return Ok(None);
    };
    let kind = json_str(t, "type").unwrap_or("").trim().to_ascii_lowercase();
    if kind.is_empty() {
        return Ok(None);
    }
    if !SINGBOX_TRANSPORTS.contains(&kind.as_str()) {
        return Err(VpnParseError::UnsupportedTransport(kind));
    }
    let header_host = t.get("headers").and_then(|h| h.get("Host").or_else(|| h.get("host")));
    let host = match kind.as_str() {
        "ws" => json_str_or_first(header_host),
        "httpupgrade" => json_str_or_first(t.get("host")).or_else(|| json_str_or_first(header_host)),
        "http" => json_str_or_first(t.get("host")),
        _ => None,
    };
    let max_early_data = t
        .get("max_early_data")
        .and_then(|v| v.as_u64())
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 0);
    Ok(Some(TransportConfig {
        path: json_str(t, "path").map(String::from),
        host,
        service_name: json_str(t, "service_name").map(String::from),
        max_early_data,
        early_data_header_name: max_early_data
            .and_then(|_| json_str(t, "early_data_header_name"))
            .map(String::from),
        kind,
    }))
}

fn json_reserved(v: Option<&serde_json::Value>) -> Option<[u8; 3]> {
    match v? {
        serde_json::Value::Array(a) if a.len() == 3 => {
            let b: Vec<u8> = a
                .iter()
                .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                .collect();
            (b.len() == 3).then(|| [b[0], b[1], b[2]])
        }
        serde_json::Value::String(s) => parse_wg_reserved(s),
        _ => None,
    }
}

/// sing-box `endpoints[]` WireGuard (1.11+) or the legacy `outbounds[]` WireGuard form.
fn singbox_json_wireguard(item: &serde_json::Value) -> Option<VpnServerConfig> {
    let peer = item.get("peers").and_then(|p| p.as_array()).and_then(|a| a.first());
    let host = peer
        .and_then(|p| json_str(p, "address"))
        .or_else(|| json_str(item, "server"))?
        .trim()
        .to_string();
    if host.is_empty() {
        return None;
    }
    let port = json_port(peer.and_then(|p| p.get("port")))
        .or_else(|| json_port(item.get("server_port")))
        .unwrap_or(51820);
    let public_key = peer
        .and_then(|p| json_str(p, "public_key"))
        .or_else(|| json_str(item, "peer_public_key"))?
        .to_string();
    let pre_shared_key = peer
        .and_then(|p| json_str(p, "pre_shared_key"))
        .or_else(|| json_str(item, "pre_shared_key"))
        .filter(|s| !s.is_empty())
        .map(String::from);
    let reserved = json_reserved(peer.and_then(|p| p.get("reserved")).or_else(|| item.get("reserved")));
    let addresses: Vec<String> = match item.get("address").or_else(|| item.get("local_address")) {
        Some(serde_json::Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).map(wg_addr_with_prefix).collect(),
        Some(serde_json::Value::String(s)) => s.split(',').filter(|x| !x.trim().is_empty()).map(wg_addr_with_prefix).collect(),
        _ => Vec::new(),
    };
    let private_key = json_str(item, "private_key")?.to_string();
    let mtu = item
        .get("mtu")
        .and_then(|v| v.as_u64())
        .and_then(|m| u16::try_from(m).ok())
        .unwrap_or(1408);
    let name = json_str(item, "tag").unwrap_or(&host).to_string();
    Some(VpnServerConfig {
        id: make_server_id("wireguard", &host, port, &name),
        country_code: guess_country_code(&name),
        name,
        host,
        port,
        protocol: VpnProtocol::Wireguard {
            private_key,
            public_key,
            pre_shared_key,
            addresses,
            mtu,
            reserved,
        },
    })
}

fn singbox_json_item(item: &serde_json::Value) -> Option<VpnServerConfig> {
    let kind = json_str(item, "type")?;
    if kind == "wireguard" {
        return singbox_json_wireguard(item);
    }
    let host = json_str(item, "server").unwrap_or("").trim().to_string();
    let server_ports: Vec<String> = item
        .get("server_ports")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let port = json_port(item.get("server_port")).or_else(|| {
        // hysteria2 with only `server_ports`: use the first port of the first range as the id port
        server_ports
            .first()
            .and_then(|r| r.split([':', '-']).next())
            .and_then(|p| p.trim().parse::<u16>().ok())
    })?;
    if host.is_empty() {
        return None;
    }
    let name = json_str(item, "tag").unwrap_or(&host).to_string();
    let tls = json_tls(item.get("tls"));
    let transport = json_transport(item).ok()?;
    let s = |k: &str| json_str(item, k).map(String::from);

    let protocol = match kind {
        "vless" => VpnProtocol::Vless {
            uuid: s("uuid")?,
            flow: s("flow"),
            packet_encoding: s("packet_encoding"),
            tls,
            transport,
        },
        "vmess" => VpnProtocol::Vmess {
            uuid: s("uuid")?,
            alter_id: item.get("alter_id").and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok()).unwrap_or(0),
            security: s("security").unwrap_or_else(|| "auto".into()),
            tls,
            transport,
        },
        "trojan" => VpnProtocol::Trojan {
            password: s("password")?,
            tls,
            transport,
        },
        "shadowsocks" => VpnProtocol::Shadowsocks {
            method: s("method")?,
            password: s("password")?,
            plugin: s("plugin"),
            plugin_opts: s("plugin_opts"),
        },
        "hysteria2" => VpnProtocol::Hysteria2 {
            password: s("password")?,
            server_ports,
            obfs_type: item.get("obfs").and_then(|o| json_str(o, "type")).map(String::from),
            obfs_password: item.get("obfs").and_then(|o| json_str(o, "password")).map(String::from),
            up_mbps: item.get("up_mbps").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()),
            down_mbps: item.get("down_mbps").and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok()),
            tls,
            pin_sha256_warning: false,
        },
        "tuic" => VpnProtocol::Tuic {
            uuid: s("uuid")?,
            password: s("password").unwrap_or_default(),
            congestion_control: s("congestion_control").unwrap_or_else(|| "cubic".into()),
            udp_relay_mode: s("udp_relay_mode").unwrap_or_else(|| "native".into()),
            zero_rtt_handshake: item.get("zero_rtt_handshake").and_then(|v| v.as_bool()).unwrap_or(false),
            tls,
        },
        _ => return None,
    };
    Some(VpnServerConfig {
        id: make_server_id(kind, &host, port, &name),
        country_code: guess_country_code(&name),
        name,
        host,
        port,
        protocol,
    })
}

fn extract_singbox_json_servers(root: &serde_json::Value) -> Vec<VpnServerConfig> {
    let sections = ["outbounds", "endpoints"];
    sections
        .iter()
        .filter_map(|k| root.get(*k).and_then(|v| v.as_array()))
        .flatten()
        .filter_map(singbox_json_item)
        .collect()
}

// ----------------------------------------------------------------------------- Clash / Mihomo

fn yaml_str<'a>(v: &'a serde_yaml::Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

fn yaml_str_or_first(v: Option<&serde_yaml::Value>) -> Option<String> {
    match v? {
        serde_yaml::Value::String(s) => Some(s.clone()),
        serde_yaml::Value::Sequence(a) => a.first().and_then(|x| x.as_str()).map(String::from),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

/// Mihomo `up`/`down` may be a number or a string like `"100 Mbps"`.
fn yaml_mbps(v: Option<&serde_yaml::Value>) -> Option<u32> {
    match v? {
        serde_yaml::Value::Number(n) => n.as_u64().and_then(|x| u32::try_from(x).ok()),
        serde_yaml::Value::String(s) => s
            .trim()
            .split(|c: char| !c.is_ascii_digit())
            .next()
            .and_then(|d| d.parse().ok()),
        _ => None,
    }
}

fn clash_transport(p: &serde_yaml::Value) -> Result<Option<TransportConfig>, VpnParseError> {
    let network = yaml_str(p, "network").unwrap_or("tcp").trim().to_ascii_lowercase();
    match network.as_str() {
        "" | "tcp" => Ok(None),
        "ws" => {
            let o = p.get("ws-opts");
            let raw_path = o.and_then(|o| yaml_str(o, "path")).unwrap_or("/").to_string();
            let (path, ed_from_path) = extract_ws_early_data(&raw_path);
            let host = o
                .and_then(|o| o.get("headers"))
                .and_then(|h| yaml_str_or_first(h.get("Host").or_else(|| h.get("host"))));
            if o.and_then(|o| o.get("v2ray-http-upgrade")).and_then(|v| v.as_bool()).unwrap_or(false) {
                return Ok(Some(TransportConfig {
                    path: Some(path),
                    host,
                    ..plain_transport("httpupgrade")
                }));
            }
            let explicit_ed = o
                .and_then(|o| o.get("max-early-data"))
                .and_then(|v| v.as_u64())
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0);
            let header = o.and_then(|o| yaml_str(o, "early-data-header-name")).map(String::from);
            let (max_early_data, early_data_header_name) = match (explicit_ed, ed_from_path) {
                (Some(ed), _) => (Some(ed), header),
                (None, Some(ed)) => (Some(ed), Some("Sec-WebSocket-Protocol".to_string())),
                (None, None) => (None, None),
            };
            Ok(Some(TransportConfig {
                path: Some(path),
                host,
                max_early_data,
                early_data_header_name,
                ..plain_transport("ws")
            }))
        }
        "grpc" => Ok(Some(TransportConfig {
            service_name: p
                .get("grpc-opts")
                .and_then(|o| yaml_str(o, "grpc-service-name"))
                .map(String::from),
            ..plain_transport("grpc")
        })),
        "h2" => {
            let o = p.get("h2-opts");
            Ok(Some(TransportConfig {
                path: o.and_then(|o| yaml_str(o, "path")).map(String::from),
                host: yaml_str_or_first(o.and_then(|o| o.get("host"))),
                ..plain_transport("http")
            }))
        }
        "http" => {
            let o = p.get("http-opts");
            Ok(Some(TransportConfig {
                path: yaml_str_or_first(o.and_then(|o| o.get("path"))),
                host: o
                    .and_then(|o| o.get("headers"))
                    .and_then(|h| yaml_str_or_first(h.get("Host").or_else(|| h.get("host")))),
                ..plain_transport("http")
            }))
        }
        other => Err(VpnParseError::UnsupportedTransport(other.to_string())),
    }
}

/// Clash `plugin` + `plugin-opts` -> SIP003 plugin name + options string understood by sing-box.
fn clash_ss_plugin(p: &serde_yaml::Value) -> Result<(Option<String>, Option<String>), VpnParseError> {
    let Some(name) = yaml_str(p, "plugin").map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok((None, None));
    };
    let o = p.get("plugin-opts");
    let opt = |k: &str| o.and_then(|o| o.get(k));
    match name {
        "obfs" | "simple-obfs" | "obfs-local" => {
            let mode = opt("mode").and_then(|v| v.as_str()).unwrap_or("http");
            let mut opts = format!("obfs={mode}");
            if let Some(h) = opt("host").and_then(|v| v.as_str()) {
                opts.push_str(&format!(";obfs-host={h}"));
            }
            Ok((Some("obfs-local".into()), Some(opts)))
        }
        "v2ray-plugin" => {
            let mode = opt("mode").and_then(|v| v.as_str()).unwrap_or("websocket");
            let mut parts = vec![format!("mode={mode}")];
            if opt("tls").and_then(|v| v.as_bool()).unwrap_or(false) {
                parts.push("tls".into());
            }
            if let Some(h) = opt("host").and_then(|v| v.as_str()) {
                parts.push(format!("host={h}"));
            }
            if let Some(path) = opt("path").and_then(|v| v.as_str()) {
                parts.push(format!("path={path}"));
            }
            if opt("mux").and_then(|v| v.as_bool()) == Some(false) {
                parts.push("mux=0".into());
            }
            Ok((Some("v2ray-plugin".into()), Some(parts.join(";"))))
        }
        other => Err(VpnParseError::UnsupportedTransport(format!("shadowsocks plugin {other}"))),
    }
}

fn clash_item(p: &serde_yaml::Value) -> Option<VpnServerConfig> {
    let kind = yaml_str(p, "type").unwrap_or("").to_ascii_lowercase();
    let host = yaml_str(p, "server").unwrap_or("").trim().to_string();
    let port = p.get("port").and_then(|v| v.as_u64()).and_then(|x| u16::try_from(x).ok()).unwrap_or(0);
    if host.is_empty() || port == 0 {
        return None;
    }
    let name = yaml_str(p, "name").unwrap_or(&host).to_string();
    let s = |k: &str| yaml_str(p, k).map(String::from);

    let reality = p.get("reality-opts");
    let reality_pub = reality.and_then(|r| yaml_str(r, "public-key")).map(String::from);
    let reality_sid = reality.and_then(|r| yaml_str(r, "short-id")).map(String::from);
    let default_tls = matches!(kind.as_str(), "trojan" | "hysteria2" | "tuic") || reality_pub.is_some();
    let tls = TlsConfig {
        enabled: p.get("tls").and_then(|v| v.as_bool()).unwrap_or(default_tls),
        server_name: s("servername").or_else(|| s("sni")).or_else(|| Some(host.clone())),
        insecure: p.get("skip-cert-verify").and_then(|v| v.as_bool()).unwrap_or(false),
        alpn: p
            .get("alpn")
            .and_then(|v| v.as_sequence())
            .map(|seq| seq.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default(),
        utls_fingerprint: parse_fingerprint(s("client-fingerprint").or_else(|| s("fingerprint")).as_ref()),
        reality_public_key: reality_pub,
        reality_short_id: reality_sid,
        disable_sni: p.get("disable-sni").and_then(|v| v.as_bool()).unwrap_or(false),
        ech_config: None,
    };

    let protocol = match kind.as_str() {
        "vless" => VpnProtocol::Vless {
            uuid: s("uuid")?,
            flow: s("flow"),
            packet_encoding: s("packet-encoding"),
            tls,
            transport: clash_transport(p).ok()?,
        },
        "vmess" => VpnProtocol::Vmess {
            uuid: s("uuid")?,
            alter_id: p.get("alterId").and_then(|v| v.as_u64()).and_then(|n| u16::try_from(n).ok()).unwrap_or(0),
            security: s("cipher").unwrap_or_else(|| "auto".into()),
            tls,
            transport: clash_transport(p).ok()?,
        },
        "trojan" => VpnProtocol::Trojan {
            password: s("password")?,
            tls,
            transport: clash_transport(p).ok()?,
        },
        "ss" => {
            let (plugin, plugin_opts) = clash_ss_plugin(p).ok()?;
            VpnProtocol::Shadowsocks {
                method: s("cipher")?,
                password: s("password")?,
                plugin,
                plugin_opts,
            }
        }
        "hysteria2" => VpnProtocol::Hysteria2 {
            password: s("password")?,
            server_ports: s("ports")
                .filter(|x| !x.trim().is_empty())
                .map(|x| convert_mport_to_singbox(&format!("{port},{x}")))
                .unwrap_or_default(),
            obfs_type: s("obfs"),
            obfs_password: s("obfs-password"),
            up_mbps: yaml_mbps(p.get("up")),
            down_mbps: yaml_mbps(p.get("down")),
            tls,
            pin_sha256_warning: false,
        },
        "tuic" => VpnProtocol::Tuic {
            uuid: s("uuid")?,
            password: s("password").unwrap_or_default(),
            congestion_control: s("congestion-controller").unwrap_or_else(|| "cubic".into()),
            udp_relay_mode: s("udp-relay-mode").unwrap_or_else(|| "native".into()),
            zero_rtt_handshake: p.get("reduce-rtt").and_then(|v| v.as_bool()).unwrap_or(false),
            tls,
        },
        "wireguard" => {
            let mut addresses = Vec::new();
            if let Some(ip4) = s("ip") {
                addresses.push(wg_addr_with_prefix(&ip4));
            }
            if let Some(ip6) = s("ipv6") {
                addresses.push(wg_addr_with_prefix(&ip6));
            }
            if addresses.is_empty() {
                addresses.push("10.0.0.2/32".into());
            }
            let reserved = match p.get("reserved") {
                Some(serde_yaml::Value::Sequence(seq)) if seq.len() == 3 => {
                    let b: Vec<u8> = seq
                        .iter()
                        .filter_map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
                        .collect();
                    (b.len() == 3).then(|| [b[0], b[1], b[2]])
                }
                Some(serde_yaml::Value::String(r)) => parse_wg_reserved(r),
                _ => None,
            };
            VpnProtocol::Wireguard {
                private_key: s("private-key")?,
                public_key: s("public-key")?,
                pre_shared_key: s("pre-shared-key").filter(|k| !k.is_empty()),
                addresses,
                mtu: p.get("mtu").and_then(|v| v.as_u64()).and_then(|m| u16::try_from(m).ok()).unwrap_or(1408),
                reserved,
            }
        }
        _ => return None,
    };

    Some(VpnServerConfig {
        id: make_server_id(&kind, &host, port, &name),
        country_code: guess_country_code(&name),
        name,
        host,
        port,
        protocol,
    })
}

fn extract_clash_yaml_servers(root: &serde_yaml::Value) -> Vec<VpnServerConfig> {
    root.get("proxies")
        .and_then(|v| v.as_sequence())
        .map(|proxies| proxies.iter().filter_map(clash_item).collect())
        .unwrap_or_default()
}

/// Fetches a remote HTTP(S) subscription trying panel-compatible `User-Agent` headers in order
/// (`v2rayNG/1.8.16` -> `ClashMetaForAndroid/2.11.0` -> `SFI/1.14.6` -> `Reopen/1.0`) with `Accept: */*`.
pub async fn fetch_subscription_with_ua_rotation(
    client: &reqwest::Client,
    url: &str,
) -> Result<ParsedSubscription, VpnParseError> {
    let mut last_err = VpnParseError::Invalid("no user-agent attempt succeeded".into());
    for ua in SUBSCRIPTION_USER_AGENTS {
        let resp = match client
            .get(url)
            .header("User-Agent", *ua)
            .header("Accept", "*/*")
            .timeout(std::time::Duration::from_secs(12))
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                last_err = VpnParseError::Invalid(format!("network error: {e}"));
                continue;
            }
        };
        if !resp.status().is_success() {
            last_err = VpnParseError::Invalid(format!("http status {}", resp.status().as_u16()));
            continue;
        }
        let mut hdr_map = BTreeMap::new();
        for (k, v) in resp.headers() {
            if let Ok(val) = v.to_str() {
                hdr_map.insert(k.as_str().to_ascii_lowercase(), val.to_string());
            }
        }
        let meta = parse_subscription_headers(&hdr_map);
        let body = match resp.text().await {
            Ok(t) => t,
            Err(e) => {
                last_err = VpnParseError::Invalid(format!("body read error: {e}"));
                continue;
            }
        };
        match parse_subscription_body(&body) {
            Ok(servers) if !servers.is_empty() => {
                return Ok(ParsedSubscription { servers, meta });
            }
            Err(e) => last_err = e,
            Ok(_) => {}
        }
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn parses_all_seven_vpn_uri_schemes_including_ipv6_and_unicode() {
        // 1. VLESS Reality + vision-udp443 normalization + Cyrillic remark + unknown param
        let vless = "vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?encryption=none&flow=xtls-rprx-vision-udp443&security=reality&sni=www.microsoft.com&fp=chrome_pq&pbk=TEST_PUBKEY&sid=01ab&spx=%2F&extra=ignored#%F0%9F%87%B3%F0%9F%87%B1%20%D0%90%D0%BC%D1%81%D1%82%D0%B5%D1%80%D0%B4%D0%B0%D0%BC";
        let s = parse_vpn_uri(vless).unwrap();
        assert_eq!(s.country_code, "NL");
        assert!(s.name.contains("Амстердам"));
        assert_eq!(s.to_summary(true, Some(42)).host, "nl.example.com");
        match s.protocol {
            VpnProtocol::Vless { flow, tls, .. } => {
                assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
                assert_eq!(tls.utls_fingerprint.as_deref(), Some("chrome"));
                assert_eq!(tls.reality_public_key.as_deref(), Some("TEST_PUBKEY"));
            }
            _ => panic!("expected vless"),
        }

        // 2. VMess V2RayN base64 JSON with string port and string aid
        let vmess_json = r#"{"v":"2","ps":"DE Frankfurt","add":"de.example.com","port":"443","id":"b831381d-6324-4d53-ad4f-8cda98b3f811","aid":"0","scy":"auto","net":"ws","host":"cdn.de.example.com","path":"/ws?ed=2048","tls":"tls","sni":"cdn.de.example.com"}"#;
        let vmess_uri = format!("vmess://{}", STANDARD_NO_PAD.encode(vmess_json));
        let s = parse_vpn_uri(&vmess_uri).unwrap();
        assert_eq!(s.country_code, "DE");
        assert_eq!(s.port, 443);
        match s.protocol {
            VpnProtocol::Vmess { transport, .. } => {
                let tr = transport.unwrap();
                assert_eq!(tr.kind, "ws");
                assert_eq!(tr.path.as_deref(), Some("/ws"));
                assert_eq!(tr.max_early_data, Some(2048));
            }
            _ => panic!("expected vmess"),
        }

        // 3. Trojan on IPv6 literal
        let trojan = "trojan://p%40ssword@[2001:db8::1]:8443?sni=trojan.example.com&alpn=h2,http/1.1#Finland%20Helsinki";
        let s = parse_vpn_uri(trojan).unwrap();
        assert_eq!(s.host, "2001:db8::1");
        assert_eq!(s.port, 8443);
        assert_eq!(s.country_code, "FI");

        // 4. Shadowsocks SIP002 + SIP003 plugin + SIP022 2022 + Legacy base64
        let sip002 = format!(
            "ss://{}@ss.example.com:8388/?plugin=simple-obfs%3Bobfs%3Dhttp#SG%20Node",
            URL_SAFE_NO_PAD.encode("aes-256-gcm:mysecret")
        );
        let s = parse_vpn_uri(&sip002).unwrap();
        assert_eq!(s.country_code, "SG");
        match s.protocol {
            VpnProtocol::Shadowsocks { plugin, .. } => assert_eq!(plugin.as_deref(), Some("obfs-local")),
            _ => panic!("expected ss"),
        }

        let sip022 = "ss://2022-blake3-aes-256-gcm:YctPZ6U7xPPcU%2Bgp3u%2B0tx%2FtRizJN9K8y%2BuKlW2qjlI%3D@192.0.2.1:8888#SS2022";
        assert!(parse_vpn_uri(sip022).is_ok());

        let legacy = format!("ss://{}#Legacy", STANDARD.encode("chacha20-ietf-poly1305:p@ss@192.0.2.2:9000"));
        let s = parse_vpn_uri(&legacy).unwrap();
        assert_eq!(s.host, "192.0.2.2");
        assert_eq!(s.port, 9000);

        // 5. Hysteria2 / hy2 with port hopping + salamander obfs + pinSHA256 warning
        let hy2 = "hy2://user:pass@hy2.example.com:443,5000-6000?obfs=salamander&obfs-password=obfspw&sni=hy2.example.com&pinSHA256=deadbeef#JP%20Tokyo";
        let s = parse_vpn_uri(hy2).unwrap();
        assert_eq!(s.country_code, "JP");
        match s.protocol {
            VpnProtocol::Hysteria2 {
                server_ports,
                pin_sha256_warning,
                ..
            } => {
                // the base port stays in the hopping set (server_ports replaces server_port)
                assert_eq!(server_ports, vec!["443:443", "5000:6000"]);
                assert!(pin_sha256_warning);
            }
            _ => panic!("expected hy2"),
        }

        // 6. TUIC v5
        let tuic = "tuic://11111111-2222-3333-4444-555555555555:secret@tuic.example.com:443?congestion_control=bbr&alpn=h3&reduce_rtt=1#US%20East";
        let s = parse_vpn_uri(tuic).unwrap();
        assert_eq!(s.country_code, "US");

        // 7. WireGuard with CSV reserved
        let wg = "wireguard://PRIVKEY%3D@wg.example.com:51820?publickey=PUBKEY%3D&address=10.0.0.2,fd00::2&mtu=1408&reserved=1,2,3#SE%20Stockholm";
        let s = parse_vpn_uri(wg).unwrap();
        assert_eq!(s.country_code, "SE");
        match s.protocol {
            VpnProtocol::Wireguard {
                addresses,
                reserved,
                ..
            } => {
                assert_eq!(addresses, vec!["10.0.0.2/32", "fd00::2/128"]);
                assert_eq!(reserved, Some([1, 2, 3]));
            }
            _ => panic!("expected wg"),
        }
    }

    #[test]
    fn rejects_happ_encrypted_xhttp_and_garbage() {
        assert_eq!(
            parse_vpn_uri("happ://crypt3/AbCdEf12345"),
            Err(VpnParseError::EncryptedHappFormat)
        );
        assert_eq!(
            parse_vpn_uri("vless://11111111-2222-3333-4444-555555555555@a.com:443?type=xhttp#bad"),
            Err(VpnParseError::UnsupportedTransport("xhttp".into()))
        );
        assert!(parse_vpn_uri("not a valid link at all").is_err());
        assert!(parse_subscription_body("<!DOCTYPE html><html><body>Login</body></html>")
            == Err(VpnParseError::HtmlResponse));
    }

    #[test]
    fn parses_subscription_formats_and_headers() {
        // Headers with base64 title and subscription-userinfo
        let mut hdrs = BTreeMap::new();
        hdrs.insert(
            "Subscription-Userinfo".into(),
            "upload=1073741824; download=2147483648; total=10737418240; expire=1900000000".into(),
        );
        hdrs.insert("Profile-Update-Interval".into(), "12".into());
        hdrs.insert(
            "Profile-Title".into(),
            format!("base64:{}", STANDARD.encode("My Provider VPN")),
        );
        let meta = parse_subscription_headers(&hdrs);
        let info = meta.to_info("sub1", "fallback");
        assert_eq!(info.title, "My Provider VPN");
        assert_eq!(info.remaining_bytes, Some(7 * 1024 * 1024 * 1024));
        assert!(!info.expired);
        assert_eq!(meta.update_interval_hours, Some(12));

        // Base64 URI list
        // (the third entry has an invalid REALITY key and must be skipped, not break the import)
        let list = "vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?security=reality&pbk=Ty7Eu9lx2Fe66UpWYjzhBTcFWyE9JDPWS2TnveCUvCU#NL\ntrojan://pw@de.example.com:443#DE\nvless://11111111-2222-3333-4444-555555555555@bad.example.com:443?security=reality&pbk=NOT_A_KEY#Bad";
        let b64 = STANDARD.encode(list);
        assert_eq!(parse_subscription_body(&b64).unwrap().len(), 2);

        // Clash YAML
        let clash = r#"
proxies:
  - name: "Netherlands 1"
    type: vless
    server: nl.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.microsoft.com
    reality-opts:
      public-key: Ty7Eu9lx2Fe66UpWYjzhBTcFWyE9JDPWS2TnveCUvCU
      short-id: "01"
  - name: "DE ws"
    type: vmess
    server: de.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    alterId: 0
    cipher: auto
    tls: true
    network: ws
    ws-opts:
      path: /ray?ed=2048
      headers:
        Host: cdn.example.com
  - name: "SG obfs"
    type: ss
    server: 203.0.113.5
    port: 8388
    cipher: chacha20-poly1305
    password: fake
    plugin: obfs
    plugin-opts:
      mode: tls
      host: www.bing.com
  - name: "unsupported plugin"
    type: ss
    server: 203.0.113.6
    port: 8388
    cipher: aes-256-gcm
    password: fake
    plugin: shadow-tls
"#;
        let parsed_clash = parse_subscription_body(clash).unwrap();
        assert_eq!(parsed_clash.len(), 3, "the shadow-tls entry is skipped");
        assert_eq!(parsed_clash[0].country_code, "NL");
        match &parsed_clash[1].protocol {
            VpnProtocol::Vmess { transport: Some(tr), .. } => {
                assert_eq!(tr.kind, "ws");
                assert_eq!(tr.path.as_deref(), Some("/ray"));
                assert_eq!(tr.host.as_deref(), Some("cdn.example.com"));
                assert_eq!(tr.max_early_data, Some(2048));
            }
            other => panic!("expected vmess ws, got {other:?}"),
        }
        match &parsed_clash[2].protocol {
            VpnProtocol::Shadowsocks { method, plugin, plugin_opts, .. } => {
                assert_eq!(method, "chacha20-ietf-poly1305");
                assert_eq!(plugin.as_deref(), Some("obfs-local"));
                assert_eq!(plugin_opts.as_deref(), Some("obfs=tls;obfs-host=www.bing.com"));
            }
            other => panic!("expected ss, got {other:?}"),
        }

        // sing-box JSON (outbounds with transport + WireGuard endpoint)
        let sb = r#"{"outbounds":[
            {"type":"trojan","tag":"FI-1","server":"fi.example.com","server_port":443,"password":"pw","tls":{"enabled":true}},
            {"type":"vless","tag":"NL-grpc","server":"nl.example.com","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":{"enabled":true,"server_name":"nl.example.com"},"transport":{"type":"grpc","service_name":"gun"}},
            {"type":"hysteria2","tag":"JP-hop","server":"jp.example.com","server_ports":["20000:30000"],"password":"pw","tls":{"enabled":true}},
            {"type":"selector","tag":"select","outbounds":["FI-1"]}
          ],
          "endpoints":[{"type":"wireguard","tag":"SE-wg","address":["10.7.0.2/32"],"private_key":"4M0W1xK3KHTAdq7xS6FUKAfcBgUaL++t3IGRqNq8lW8=",
            "peers":[{"address":"wg.example.com","port":51820,"public_key":"nKoM/WfMmKen8UJFVoATAvlkz80S7oon2ws6y0GoXTs=","allowed_ips":["0.0.0.0/0"]}]}]}"#;
        let parsed_sb = parse_subscription_body(sb).unwrap();
        assert_eq!(parsed_sb.len(), 4);
        assert_eq!(parsed_sb[0].country_code, "FI");
        assert!(matches!(&parsed_sb[1].protocol, VpnProtocol::Vless { transport: Some(t), .. } if t.kind == "grpc" && t.service_name.as_deref() == Some("gun")));
        assert!(matches!(&parsed_sb[2].protocol, VpnProtocol::Hysteria2 { server_ports, .. } if server_ports == &vec!["20000:30000".to_string()]));
        assert!(matches!(&parsed_sb[3].protocol, VpnProtocol::Wireguard { .. }));
        assert_eq!(parsed_sb[3].host, "wg.example.com");
    }

    #[test]
    fn normalizes_values_sing_box_would_reject() {
        // flow=none, vision on ws, Xray fingerprint, padded std-base64 REALITY key
        let s = parse_vpn_uri("vless://11111111-2222-3333-4444-555555555555@a.example.com:443?security=reality&pbk=Ty7Eu9lx2Fe66UpWYjzhBTcFWyE9JDPWS2TnveCUvCU%3D&sid=AB&fp=randomizednoalpn&flow=none#A").unwrap();
        assert!(check_singbox_compat(&s).is_ok(), "{:?}", check_singbox_compat(&s));
        match &s.protocol {
            VpnProtocol::Vless { flow, tls, .. } => {
                assert_eq!(flow, &None);
                assert_eq!(tls.utls_fingerprint.as_deref(), Some("randomized"));
                assert_eq!(tls.reality_public_key.as_deref(), Some("Ty7Eu9lx2Fe66UpWYjzhBTcFWyE9JDPWS2TnveCUvCU"));
                assert_eq!(tls.reality_short_id.as_deref(), Some("ab"));
            }
            _ => unreachable!(),
        }
        let s = parse_vpn_uri("vless://11111111-2222-3333-4444-555555555555@b.example.com:443?security=tls&type=ws&flow=xtls-rprx-vision#B").unwrap();
        assert!(matches!(&s.protocol, VpnProtocol::Vless { flow: None, .. }), "vision is dropped on ws");

        // hy2 with a pure range in the authority, reversed range in mport
        let s = parse_vpn_uri("hysteria2://pw@h.example.com:20000-30000/?sni=h.example.com#H").unwrap();
        assert_eq!(s.port, 20000);
        assert!(matches!(&s.protocol, VpnProtocol::Hysteria2 { server_ports, .. } if server_ports == &vec!["20000:30000".to_string()]));
        let s = parse_vpn_uri("hysteria2://pw@h.example.com:443?mport=6000-5000#H").unwrap();
        assert!(matches!(&s.protocol, VpnProtocol::Hysteria2 { server_ports, .. } if server_ports == &vec!["443:443".to_string(), "5000:6000".to_string()]));

        // rejected: unsupported SS method / plugin, broken 2022 key, short REALITY key, long short id
        for bad in [
            "ss://YmYtY2ZiOnB3@203.0.113.1:8388#bf",                                  // bf-cfb:pw
            "ss://YWVzLTI1Ni1nY206cHc@203.0.113.1:8388/?plugin=kcptun%3Bmode%3Dfast#kcp", // aes-256-gcm:pw + kcptun
            "ss://2022-blake3-aes-256-gcm:c2hvcnQ%3D@203.0.113.1:8388#short",
            "vless://11111111-2222-3333-4444-555555555555@c.example.com:443?security=reality&pbk=Ty7Eu9lx2Fe66UpWYjzh#C",
            "vless://11111111-2222-3333-4444-555555555555@c.example.com:443?security=reality&pbk=Ty7Eu9lx2Fe66UpWYjzhBTcFWyE9JDPWS2TnveCUvCU&sid=0123456789abcdef01#C",
            "wireguard://short@wg.example.com:51820?publickey=short#W",
        ] {
            let parsed = parse_vpn_uri(bad);
            assert!(
                parsed.as_ref().map(|s| check_singbox_compat(s).is_err()).unwrap_or(true),
                "{bad} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn rotates_user_agent_when_panel_returns_html_for_first_ua() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.contains("ClashMetaForAndroid") {
                        let body = "proxies:\n  - name: NL-01\n    type: trojan\n    server: nl.example.com\n    port: 443\n    password: secret\n";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nProfile-Title: Panel Sub\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let body = "<!DOCTYPE html><html><body>Web panel</body></html>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                }
            }
        });

        let client = reqwest::Client::new();
        let sub = fetch_subscription_with_ua_rotation(&client, &format!("http://{addr}/sub"))
            .await
            .unwrap();
        assert_eq!(sub.servers.len(), 1);
        assert_eq!(sub.meta.title.as_deref(), Some("Panel Sub"));
    }
}
