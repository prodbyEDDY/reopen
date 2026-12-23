use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PIPE_NAME: &str = r"\\.\pipe\reopen";
pub const MAX_FRAME_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    ServiceUnavailable,
    InvalidDomain,
    InvalidArgument,
    BinaryIntegrityFailed,
    VpnHappEncrypted,
    VpnParseError,
    VpnProtocolBlocked,
    NetworkOffline,
    WhitelistMode,
    ConflictDetected,
    /// Game mode is on: nothing that needs the driver may start.
    GamePaused,
    CatalogSignatureInvalid,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: ErrorCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl RpcError {
    pub fn new(code: ErrorCode, detail: impl Into<Option<String>>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRoute {
    Bypass,
    Vpn,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    Auto,
    Always,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VpnScope {
    Blocked,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanScope {
    Fast,
    Full,
    Single,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanDepth {
    Fast,
    Deep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Ok,
    Scanning,
    NeedVpn,
    GeoBlock,
    Failed,
    Waiting,
    Direct,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockClassification {
    Ok,
    Dns,
    DpiSni,
    Freeze,
    Throttle,
    IpBlock,
    GeoBlock,
    NoNetwork,
    WhitelistOnly,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRuntimeStatus {
    pub id: String,
    pub state: ServiceState,
    pub route: ServiceRoute,
    pub enabled: bool,
    pub pinned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classification: Option<BlockClassification>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomDomainEntry {
    pub domain: String,
    pub route: ServiceRoute,
    pub enabled: bool,
    pub state: ServiceState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpnServerSummary {
    pub id: String,
    pub name: String,
    pub country_code: String,
    /// Hostname only — NEVER secrets, UUIDs, passwords, or query parameters (Section 3.6)
    pub host: String,
    pub protocol: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ping_ms: Option<u32>,
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionInfo {
    pub id: String,
    pub title: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire_at: Option<DateTime<Utc>>,
    pub expired: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProfileSummary {
    pub profile_id: String,
    pub country_code: String,
    pub isp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_scan_at: Option<DateTime<Utc>>,
    pub is_new_network: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictProcess {
    pub display_name: String,
    pub process_name: String,
    pub reason_code: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub autostart: bool,
    pub auto_check: bool,
    pub game_mode: bool,
    pub dns_mode: DnsMode,
    pub telemetry_opt_in: bool,
    pub language: String, // "auto" | "ru" | "en"
    pub country_override: Option<String>, // None = auto, or "RU" | "VN"
    pub update_mode: String, // "auto" | "notify"
    pub vpn_scope: VpnScope,
    pub vpn_ru_direct: bool,
    pub vpn_auto_fastest: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            autostart: true,
            auto_check: true,
            game_mode: true,
            dns_mode: DnsMode::Auto,
            telemetry_opt_in: false, // Section 10: OFF by default
            language: "auto".to_string(),
            country_override: None,
            update_mode: "auto".to_string(),
            vpn_scope: VpnScope::Blocked,
            vpn_ru_direct: true,
            vpn_auto_fastest: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatus {
    pub bypass_on: bool,
    pub vpn_on: bool,
    pub vpn_configured: bool,
    pub scanning: bool,
    pub first_run: bool,
    pub offline: bool,
    pub whitelist_mode: bool,
    pub game_pause_active: Option<String>,
    pub missing_binaries: Vec<String>,
    pub conflicts: Vec<ConflictProcess>,
    pub network: NetworkProfileSummary,
    pub services: BTreeMap<String, ServiceRuntimeStatus>,
    pub custom_domains: Vec<CustomDomainEntry>,
    pub vpn_servers: Vec<VpnServerSummary>,
    pub subscription: Option<SubscriptionInfo>,
    pub settings: AppSettings,
    pub app_version: String,
    pub catalog_version: String,
    /// Why the bypass engine is not running although it should (e.g. `binary_missing`,
    /// `integrity_failed`, `driver_failed`, `winws2_crashed`, `dns_failed`).
    #[serde(default)]
    pub bypass_error: Option<String>,
    /// Why the VPN is not running although it should (`binary_missing`, `no_servers`,
    /// `config_failed`, `vpn_start_failed`, `vpn_crashed`).
    #[serde(default)]
    pub vpn_error: Option<String>,
}

/// Strictly fixed JSON-RPC method set (Section 3.3 & 3.4).
/// Arbitrary executables, CLI flags, or file paths are structurally impossible.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "camelCase")]
pub enum RpcRequest {
    GetStatus,
    SetBypass { on: bool },
    SetVpn { on: bool },
    StartScan {
        scope: ScanScope,
        depth: ScanDepth,
        #[serde(default)]
        service_id: Option<String>,
        #[serde(default)]
        ignore_conflicts: bool,
    },
    CancelScan,
    SubscribeEvents,
    SetServiceRoute {
        service_id: String,
        route: ServiceRoute,
    },
    SetServiceEnabled {
        service_id: String,
        enabled: bool,
    },
    SetServicePinned {
        service_id: String,
        pinned: bool,
    },
    AddCustomDomain { domain: String },
    RemoveCustomDomain { domain: String },
    SetDnsMode { mode: DnsMode },
    ImportVpn { link_or_url: String },
    RefreshSubscription { id: String },
    SelectServer { id: String }, // server id or "auto"
    SetVpnScope { scope: VpnScope, ru_direct: bool },
    ExportDiagnostics,
    ResetAll { keep_vpn: bool },
    GetSettings,
    SetSettings { settings: AppSettings },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcEnvelope {
    pub id: u64,
    #[serde(flatten)]
    pub request: RpcRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)] // a handful of short-lived values, boxing gains nothing
pub enum ServiceEvent {
    StatusChanged(SystemStatus),
    ScanProgress {
        percent: u8,
        done: usize,
        total: usize,
        eta_seconds: u32,
        current_service_id: Option<String>,
        found_working_count: usize,
        service_states: BTreeMap<String, ServiceState>,
    },
    ScanCompleted {
        working_count: usize,
        total_count: usize,
        vpn_only_ids: Vec<String>,
        duration_seconds: u32,
    },
    LogLine {
        level: String,
        timestamp: DateTime<Utc>,
        message: String,
    },
    Notification {
        code: String,
        service_id: Option<String>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_request_roundtrip() {
        let env = RpcEnvelope {
            id: 42,
            request: RpcRequest::SetServiceRoute {
                service_id: "youtube".into(),
                route: ServiceRoute::Bypass,
            },
        };
        let raw = serde_json::to_string(&env).unwrap();
        let parsed: RpcEnvelope = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed.id, 42);
        match parsed.request {
            RpcRequest::SetServiceRoute { service_id, route } => {
                assert_eq!(service_id, "youtube");
                assert_eq!(route, ServiceRoute::Bypass);
            }
            _ => panic!("unexpected variant"),
        }
    }

    #[test]
    fn rejects_unknown_rpc_method() {
        let evil = r#"{"id":1,"method":"execCommand","params":{"cmd":"whoami"}}"#;
        let res: Result<RpcEnvelope, _> = serde_json::from_str(evil);
        assert!(res.is_err(), "unknown methods must fail deserialization");
    }

    #[test]
    fn default_settings_telemetry_is_opt_in_false() {
        let s = AppSettings::default();
        assert!(!s.telemetry_opt_in);
        assert_eq!(s.vpn_scope, VpnScope::Blocked);
        assert!(s.vpn_ru_direct);
    }
}
