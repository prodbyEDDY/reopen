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

fn normalize_fingerprint(fp: &str) -> String {
    let f = fp.trim().to_ascii_lowercase();
    if f.is_empty() || f.starts_with("chrome_pq") || f.starts_with("chrome_psk") {
        "chrome".to_string()
    } else {
        f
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
pub fn parse_vpn_uri(raw: &str) -> Result<VpnServerConfig, VpnParseError> {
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
        if let Some(fp) = q.get("fp").filter(|s| !s.is_empty()) {
            tls.utls_fingerprint = Some(normalize_fingerprint(fp));
        }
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
        if let Some(fp) = v.get("fp").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            tls.utls_fingerprint = Some(normalize_fingerprint(fp));
        }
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
        tls.insecure = parse_bool(q.get("allowinsecure")) || parse_bool(q.get("insecure"));
        if let Some(fp) = q.get("fp").filter(|s| !s.is_empty()) {
            tls.utls_fingerprint = Some(normalize_fingerprint(fp));
        }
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

fn convert_mport_to_singbox(mport: &str) -> Vec<String> {
    mport
        .split(',')
        .filter_map(|part| {
            let t = part.trim();
            if t.is_empty() {
                return None;
            }
            if let Some((a, b)) = t.split_once('-') {
                let start = a.trim().parse::<u16>().ok()?;
                let end = b.trim().parse::<u16>().ok()?;
                Some(format!("{start}:{end}"))
            } else {
                let p = t.parse::<u16>().ok()?;
                Some(format!("{p}:{p}"))
            }
        })
        .collect()
}

fn parse_hysteria2(uri: &str) -> Result<VpnServerConfig, VpnParseError> {
    // Normalize hy2:// -> hysteria2:// and handle comma mport in authority (host:443,5000-6000)
    let normalized = if uri.to_ascii_lowercase().starts_with("hy2://") {
        format!("hysteria2://{}", &uri[6..])
    } else {
        uri.to_string()
    };

    // Extract optional comma port-hopping list from authority before Url::parse
    let mut inline_mports: Option<String> = None;
    let parse_target = if let Some(after_scheme) = normalized.strip_prefix("hysteria2://") {
        let auth_end = after_scheme
            .find(|c| c == '/' || c == '?' || c == '#')
            .unwrap_or(after_scheme.len());
        let auth = &after_scheme[..auth_end];
        let rest = &after_scheme[auth_end..];
        if let Some((base_auth, mports)) = auth.split_once(',') {
            inline_mports = Some(mports.to_string());
            format!("hysteria2://{base_auth}{rest}")
        } else {
            normalized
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

    let mut server_ports = Vec::new();
    if let Some(mp) = inline_mports.or_else(|| q.get("mport").cloned()) {
        server_ports = convert_mport_to_singbox(&mp);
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
            let servers = extract_singbox_json_servers(&val);
            if !servers.is_empty() {
                return Ok(servers);
            }
        }
    }

    // 2. Clash / Mihomo YAML (`proxies:`)
    if cleaned.contains("proxies:") {
        if let Ok(yaml_val) = serde_yaml::from_str::<serde_yaml::Value>(&cleaned) {
            let servers = extract_clash_yaml_servers(&yaml_val);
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

fn parse_uri_lines(text: &str) -> Vec<VpnServerConfig> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|line| parse_vpn_uri(line).ok())
        .collect()
}

fn extract_singbox_json_servers(root: &serde_json::Value) -> Vec<VpnServerConfig> {
    let mut out = Vec::new();
    if let Some(arr) = root.get("outbounds").and_then(|v| v.as_array()) {
        for item in arr {
            let kind = item.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let host = item.get("server").and_then(|v| v.as_str()).unwrap_or("");
            let port = item.get("server_port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
            if host.is_empty() || port == 0 {
                continue;
            }
            let name = item
                .get("tag")
                .and_then(|v| v.as_str())
                .unwrap_or(host)
                .to_string();

            let tls_val = item.get("tls");
            let tls = TlsConfig {
                enabled: tls_val.and_then(|t| t.get("enabled")).and_then(|v| v.as_bool()).unwrap_or(false),
                server_name: tls_val.and_then(|t| t.get("server_name")).and_then(|v| v.as_str()).map(String::from),
                insecure: tls_val.and_then(|t| t.get("insecure")).and_then(|v| v.as_bool()).unwrap_or(false),
                alpn: tls_val
                    .and_then(|t| t.get("alpn"))
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                    .unwrap_or_default(),
                utls_fingerprint: tls_val
                    .and_then(|t| t.get("utls"))
                    .and_then(|u| u.get("fingerprint"))
                    .and_then(|v| v.as_str())
                    .map(normalize_fingerprint),
                reality_public_key: tls_val
                    .and_then(|t| t.get("reality"))
                    .and_then(|r| r.get("public_key"))
                    .and_then(|v| v.as_str())
                    .map(String::from),
                reality_short_id: tls_val
                    .and_then(|t| t.get("reality"))
                    .and_then(|r| r.get("short_id"))
                    .and_then(|v| v.as_str())
                    .map(String::from),
                disable_sni: tls_val.and_then(|t| t.get("disable_sni")).and_then(|v| v.as_bool()).unwrap_or(false),
                ech_config: None,
            };

            let proto = match kind {
                "vless" => item.get("uuid").and_then(|v| v.as_str()).map(|uuid| VpnProtocol::Vless {
                    uuid: uuid.to_string(),
                    flow: item.get("flow").and_then(|v| v.as_str()).map(String::from),
                    packet_encoding: item.get("packet_encoding").and_then(|v| v.as_str()).map(String::from),
                    tls,
                    transport: None,
                }),
                "vmess" => item.get("uuid").and_then(|v| v.as_str()).map(|uuid| VpnProtocol::Vmess {
                    uuid: uuid.to_string(),
                    alter_id: item.get("alter_id").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
                    security: item.get("security").and_then(|v| v.as_str()).unwrap_or("auto").to_string(),
                    tls,
                    transport: None,
                }),
                "trojan" => item.get("password").and_then(|v| v.as_str()).map(|password| VpnProtocol::Trojan {
                    password: password.to_string(),
                    tls,
                    transport: None,
                }),
                "shadowsocks" => {
                    let method = item.get("method").and_then(|v| v.as_str());
                    let password = item.get("password").and_then(|v| v.as_str());
                    method.zip(password).map(|(m, p)| VpnProtocol::Shadowsocks {
                        method: m.to_string(),
                        password: p.to_string(),
                        plugin: item.get("plugin").and_then(|v| v.as_str()).map(String::from),
                        plugin_opts: item.get("plugin_opts").and_then(|v| v.as_str()).map(String::from),
                    })
                }
                "hysteria2" => item.get("password").and_then(|v| v.as_str()).map(|password| {
                    VpnProtocol::Hysteria2 {
                        password: password.to_string(),
                        server_ports: Vec::new(),
                        obfs_type: item.get("obfs").and_then(|o| o.get("type")).and_then(|v| v.as_str()).map(String::from),
                        obfs_password: item.get("obfs").and_then(|o| o.get("password")).and_then(|v| v.as_str()).map(String::from),
                        up_mbps: item.get("up_mbps").and_then(|v| v.as_u64()).map(|n| n as u32),
                        down_mbps: item.get("down_mbps").and_then(|v| v.as_u64()).map(|n| n as u32),
                        tls,
                        pin_sha256_warning: false,
                    }
                }),
                "tuic" => item.get("uuid").and_then(|v| v.as_str()).map(|uuid| VpnProtocol::Tuic {
                    uuid: uuid.to_string(),
                    password: item.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    congestion_control: item
                        .get("congestion_control")
                        .and_then(|v| v.as_str())
                        .unwrap_or("cubic")
                        .to_string(),
                    udp_relay_mode: item
                        .get("udp_relay_mode")
                        .and_then(|v| v.as_str())
                        .unwrap_or("native")
                        .to_string(),
                    zero_rtt_handshake: item
                        .get("zero_rtt_handshake")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    tls,
                }),
                _ => None,
            };

            if let Some(protocol) = proto {
                out.push(VpnServerConfig {
                    id: make_server_id(kind, host, port, &name),
                    country_code: guess_country_code(&name),
                    name,
                    host: host.to_string(),
                    port,
                    protocol,
                });
            }
        }
    }
    out
}

fn extract_clash_yaml_servers(root: &serde_yaml::Value) -> Vec<VpnServerConfig> {
    let mut out = Vec::new();
    let Some(proxies) = root.get("proxies").and_then(|v| v.as_sequence()) else {
        return out;
    };
    for p in proxies {
        let kind = p.get("type").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        let host = p.get("server").and_then(|v| v.as_str()).unwrap_or("");
        let port = p.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
        if host.is_empty() || port == 0 {
            continue;
        }
        let name = p.get("name").and_then(|v| v.as_str()).unwrap_or(host).to_string();

        let reality_pub = p
            .get("reality-opts")
            .and_then(|r| r.get("public-key"))
            .and_then(|v| v.as_str())
            .map(String::from);
        let reality_sid = p
            .get("reality-opts")
            .and_then(|r| r.get("short-id"))
            .and_then(|v| v.as_str())
            .map(String::from);

        let tls = TlsConfig {
            enabled: p.get("tls").and_then(|v| v.as_bool()).unwrap_or(matches!(kind.as_str(), "trojan" | "hysteria2" | "tuic")),
            server_name: p
                .get("servername")
                .or_else(|| p.get("sni"))
                .and_then(|v| v.as_str())
                .map(String::from)
                .or_else(|| Some(host.to_string())),
            insecure: p.get("skip-cert-verify").and_then(|v| v.as_bool()).unwrap_or(false),
            alpn: p
                .get("alpn")
                .and_then(|v| v.as_sequence())
                .map(|seq| seq.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default(),
            utls_fingerprint: p
                .get("client-fingerprint")
                .or_else(|| p.get("fingerprint"))
                .and_then(|v| v.as_str())
                .map(normalize_fingerprint)
                .or_else(|| reality_pub.as_ref().map(|_| "chrome".to_string())),
            reality_public_key: reality_pub,
            reality_short_id: reality_sid,
            disable_sni: p.get("disable-sni").and_then(|v| v.as_bool()).unwrap_or(false),
            ech_config: None,
        };

        let proto = match kind.as_str() {
            "vless" => p.get("uuid").and_then(|v| v.as_str()).map(|uuid| VpnProtocol::Vless {
                uuid: uuid.to_string(),
                flow: p.get("flow").and_then(|v| v.as_str()).map(String::from),
                packet_encoding: None,
                tls,
                transport: None,
            }),
            "vmess" => p.get("uuid").and_then(|v| v.as_str()).map(|uuid| VpnProtocol::Vmess {
                uuid: uuid.to_string(),
                alter_id: p.get("alterId").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
                security: p.get("cipher").and_then(|v| v.as_str()).unwrap_or("auto").to_string(),
                tls,
                transport: None,
            }),
            "trojan" => p.get("password").and_then(|v| v.as_str()).map(|pw| VpnProtocol::Trojan {
                password: pw.to_string(),
                tls,
                transport: None,
            }),
            "ss" => p
                .get("cipher")
                .and_then(|v| v.as_str())
                .zip(p.get("password").and_then(|v| v.as_str()))
                .map(|(m, pw)| VpnProtocol::Shadowsocks {
                    method: m.to_string(),
                    password: pw.to_string(),
                    plugin: p.get("plugin").and_then(|v| v.as_str()).map(String::from),
                    plugin_opts: None,
                }),
            "hysteria2" => p.get("password").and_then(|v| v.as_str()).map(|pw| VpnProtocol::Hysteria2 {
                password: pw.to_string(),
                server_ports: p
                    .get("ports")
                    .and_then(|v| v.as_str())
                    .map(convert_mport_to_singbox)
                    .unwrap_or_default(),
                obfs_type: p.get("obfs").and_then(|v| v.as_str()).map(String::from),
                obfs_password: p.get("obfs-password").and_then(|v| v.as_str()).map(String::from),
                up_mbps: None,
                down_mbps: None,
                tls,
                pin_sha256_warning: false,
            }),
            "tuic" => p.get("uuid").and_then(|v| v.as_str()).map(|uuid| VpnProtocol::Tuic {
                uuid: uuid.to_string(),
                password: p.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                congestion_control: p
                    .get("congestion-controller")
                    .and_then(|v| v.as_str())
                    .unwrap_or("cubic")
                    .to_string(),
                udp_relay_mode: p
                    .get("udp-relay-mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("native")
                    .to_string(),
                zero_rtt_handshake: p.get("reduce-rtt").and_then(|v| v.as_bool()).unwrap_or(false),
                tls,
            }),
            "wireguard" => p
                .get("private-key")
                .and_then(|v| v.as_str())
                .zip(p.get("public-key").and_then(|v| v.as_str()))
                .map(|(priv_k, pub_k)| {
                    let mut addrs = Vec::new();
                    if let Some(ip4) = p.get("ip").and_then(|v| v.as_str()) {
                        addrs.push(if ip4.contains('/') { ip4.to_string() } else { format!("{ip4}/32") });
                    }
                    if let Some(ip6) = p.get("ipv6").and_then(|v| v.as_str()) {
                        addrs.push(if ip6.contains('/') { ip6.to_string() } else { format!("{ip6}/128") });
                    }
                    if addrs.is_empty() {
                        addrs.push("10.0.0.2/32".into());
                    }
                    VpnProtocol::Wireguard {
                        private_key: priv_k.to_string(),
                        public_key: pub_k.to_string(),
                        pre_shared_key: p.get("pre-shared-key").and_then(|v| v.as_str()).map(String::from),
                        addresses: addrs,
                        mtu: p.get("mtu").and_then(|v| v.as_u64()).unwrap_or(1408) as u16,
                        reserved: None,
                    }
                }),
            _ => None,
        };

        if let Some(protocol) = proto {
            out.push(VpnServerConfig {
                id: make_server_id(&kind, host, port, &name),
                country_code: guess_country_code(&name),
                name,
                host: host.to_string(),
                port,
                protocol,
            });
        }
    }
    out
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
                assert_eq!(server_ports, vec!["5000:6000"]);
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
        let list = "vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?security=reality&pbk=ABC#NL\ntrojan://pw@de.example.com:443#DE";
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
      public-key: TEST_PBK
      short-id: "01"
"#;
        let parsed_clash = parse_subscription_body(clash).unwrap();
        assert_eq!(parsed_clash.len(), 1);
        assert_eq!(parsed_clash[0].country_code, "NL");

        // sing-box JSON
        let sb = r#"{"outbounds":[{"type":"trojan","tag":"FI-1","server":"fi.example.com","server_port":443,"password":"pw","tls":{"enabled":true}}]}"#;
        let parsed_sb = parse_subscription_body(sb).unwrap();
        assert_eq!(parsed_sb.len(), 1);
        assert_eq!(parsed_sb[0].country_code, "FI");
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
