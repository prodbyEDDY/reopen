use chrono::{DateTime, Utc};
use reopen_ipc::DnsMode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub profile_id: String,
    pub country_code: String,
    pub isp: String,
    pub asn: Option<u32>,
    pub dns_mode: DnsMode,
    pub strategies_by_service: BTreeMap<String, String>,
    pub last_scan_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileStore {
    pub profiles: BTreeMap<String, NetworkProfile>,
}

/// Computes an anonymous deterministic profile ID from gateway MAC + SSID (Section 5.2).
pub fn compute_network_profile_id(gateway_mac: &str, ssid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(gateway_mac.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(ssid.trim().as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

/// Resolves active catalog country according to Section 6.5 priority:
/// 1. Manual user override in Settings (never overridden by auto-detection)
/// 2. Network-detected country (ASN/ISP — primary automatic source)
/// 3. Windows region code fallback
/// 4. System language fallback (`ru*` -> RU, `vi*` -> VN, otherwise RU/VN default)
pub fn resolve_country(
    manual_override: Option<&str>,
    network_country: Option<&str>,
    windows_region: Option<&str>,
    system_locale: Option<&str>,
) -> String {
    if let Some(m) = manual_override.filter(|s| !s.is_empty() && *s != "auto") {
        return m.to_ascii_uppercase();
    }
    if let Some(n) = network_country.filter(|s| s.len() == 2) {
        return n.to_ascii_uppercase();
    }
    if let Some(r) = windows_region.filter(|s| s.len() == 2) {
        return r.to_ascii_uppercase();
    }
    if let Some(loc) = system_locale {
        let lower = loc.to_ascii_lowercase();
        if lower.starts_with("vi") {
            return "VN".into();
        }
        if lower.starts_with("ru") {
            return "RU".into();
        }
    }
    "RU".into()
}

pub fn save_profiles(path: &Path, store: &ProfileStore) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(store)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load_profiles(path: &Path) -> std::io::Result<ProfileStore> {
    if !path.exists() {
        return Ok(ProfileStore::default());
    }
    let data = std::fs::read(path)?;
    Ok(serde_json::from_slice(&data).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn russian_windows_on_vietnam_network_selects_vn_unless_manual_override() {
        // Section 15 DoD requirement: RU Windows on VN network sees VN catalog
        assert_eq!(resolve_country(None, Some("VN"), Some("RU"), Some("ru-RU")), "VN");
        // Manual override is never overridden by network detection
        assert_eq!(resolve_country(Some("RU"), Some("VN"), Some("VN"), Some("vi-VN")), "RU");
        // Fallback chain when offline
        assert_eq!(resolve_country(None, None, Some("VN"), Some("ru-RU")), "VN");
        assert_eq!(resolve_country(None, None, None, Some("ru-RU")), "RU");
    }

    #[test]
    fn profile_id_is_deterministic_and_does_not_leak_ssid() {
        let id1 = compute_network_profile_id("AA:BB:CC:DD:EE:FF", "MyHomeWifi");
        let id2 = compute_network_profile_id("aa:bb:cc:dd:ee:ff", "MyHomeWifi");
        assert_eq!(id1, id2);
        assert_eq!(id1.len(), 16);
        assert!(!id1.contains("MyHomeWifi"));
    }
}
