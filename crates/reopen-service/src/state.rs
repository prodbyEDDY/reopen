//! Persistent service state (`%ProgramData%\Reopen\state.json`) and derivation of the
//! per-service runtime view shown in the UI.

use chrono::{DateTime, Utc};
use reopen_core::catalog::ServiceCatalog;
use reopen_ipc::{
    AppSettings, BlockClassification, CustomDomainEntry, ServiceRoute, ServiceRuntimeStatus,
    ServiceState, SubscriptionInfo, VpnServerSummary,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const STATE_VERSION: u32 = 1;

/// Explicit user choices; everything not listed here follows the country defaults.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserPrefs {
    #[serde(default)]
    pub pinned: BTreeMap<String, bool>,
    #[serde(default)]
    pub enabled: BTreeMap<String, bool>,
    #[serde(default)]
    pub routes: BTreeMap<String, ServiceRoute>,
}

/// Scan outcome for one service (or custom domain) in one network profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScanResult {
    pub state: ServiceState,
    #[serde(default)]
    pub strategy_id: Option<String>,
    #[serde(default)]
    pub classification: Option<BlockClassification>,
    /// The ISP resolver lies about this service (needs Safe DNS).
    #[serde(default)]
    pub dns_blocked: bool,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileRecord {
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub isp: String,
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub last_scan_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub results: BTreeMap<String, ScanResult>,
    #[serde(default)]
    pub custom_results: BTreeMap<String, ScanResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedState {
    pub version: u32,
    pub settings: AppSettings,
    pub bypass_on: bool,
    pub vpn_on: bool,
    pub first_run: bool,
    #[serde(default)]
    pub prefs: UserPrefs,
    #[serde(default)]
    pub custom_domains: Vec<CustomDomainEntry>,
    #[serde(default)]
    pub current_profile: String,
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileRecord>,
    #[serde(default)]
    pub subscription: Option<SubscriptionInfo>,
    #[serde(default)]
    pub vpn_servers: Vec<VpnServerSummary>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            version: STATE_VERSION,
            settings: AppSettings::default(),
            bypass_on: false,
            vpn_on: false,
            first_run: true,
            prefs: UserPrefs::default(),
            custom_domains: Vec::new(),
            current_profile: String::new(),
            profiles: BTreeMap::new(),
            subscription: None,
            vpn_servers: Vec::new(),
        }
    }
}

impl PersistedState {
    /// Missing fields take defaults (new versions add settings). A file that can't be parsed is
    /// kept as `state.json.bad` for diagnostics instead of being silently overwritten.
    pub fn load(path: &Path) -> Self {
        let Ok(bytes) = std::fs::read(path) else { return Self::default() };
        match serde_json::from_slice::<PersistedState>(&bytes) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("state.json unreadable ({e}); starting with defaults");
                let _ = std::fs::copy(path, path.with_extension("json.bad"));
                Self::default()
            }
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(&tmp, path)
    }

    pub fn profile(&self) -> Option<&ProfileRecord> {
        self.profiles.get(&self.current_profile)
    }

    pub fn profile_mut(&mut self) -> &mut ProfileRecord {
        let key = self.current_profile.clone();
        self.profiles.entry(key).or_default()
    }
}

/// Builds the per-service status map for `country` from catalog defaults, user prefs and
/// the scan results of the current network profile.
pub fn derive_services(
    catalog: &ServiceCatalog,
    country: &str,
    prefs: &UserPrefs,
    profile: Option<&ProfileRecord>,
) -> BTreeMap<String, ServiceRuntimeStatus> {
    let mut map = BTreeMap::new();
    for svc in &catalog.services {
        let reg = svc.regions.get(country);
        let vpn_only = reg.map(|r| r.is_vpn_only()).unwrap_or(false);
        let default_pinned = reg
            .and_then(|r| r.pin_rank)
            .map(|r| r <= 6)
            .unwrap_or(false);
        let default_route = if vpn_only {
            ServiceRoute::Vpn
        } else {
            ServiceRoute::Bypass
        };
        let route = prefs.routes.get(&svc.id).copied().unwrap_or(default_route);
        let enabled = prefs
            .enabled
            .get(&svc.id)
            .copied()
            .unwrap_or(reg.is_some());
        let pinned = prefs
            .pinned
            .get(&svc.id)
            .copied()
            .unwrap_or(default_pinned);
        let result = profile.and_then(|p| p.results.get(&svc.id));
        let state = if !enabled {
            ServiceState::Disabled
        } else if route == ServiceRoute::Direct {
            ServiceState::Direct
        } else if let Some(r) = result {
            r.state
        } else if let Some(r) = reg {
            match r.block.as_str() {
                "geo_block" => ServiceState::GeoBlock,
                "ip_block" => ServiceState::NeedVpn,
                _ => ServiceState::Waiting,
            }
        } else {
            ServiceState::Waiting
        };
        map.insert(
            svc.id.clone(),
            ServiceRuntimeStatus {
                id: svc.id.clone(),
                state,
                route,
                enabled,
                pinned,
                strategy_id: result.and_then(|r| r.strategy_id.clone()),
                classification: result.and_then(|r| r.classification),
                last_checked: result.map(|r| r.checked_at),
            },
        );
    }
    map
}

/// Applies profile results to custom domains (state + strategy).
pub fn derive_custom_domains(
    domains: &[CustomDomainEntry],
    profile: Option<&ProfileRecord>,
) -> Vec<CustomDomainEntry> {
    domains
        .iter()
        .map(|d| {
            let mut e = d.clone();
            let res = profile.and_then(|p| p.custom_results.get(&d.domain));
            e.strategy_id = res.and_then(|r| r.strategy_id.clone());
            e.state = if !d.enabled {
                ServiceState::Disabled
            } else if d.route == ServiceRoute::Direct {
                ServiceState::Direct
            } else {
                res.map(|r| r.state).unwrap_or(ServiceState::Waiting)
            };
            e
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use reopen_core::catalog::load_embedded_catalog;

    #[test]
    fn defaults_pin_top6_and_enable_region_services() {
        let cat = load_embedded_catalog().unwrap();
        let map = derive_services(&cat, "VN", &UserPrefs::default(), None);
        let pinned: Vec<_> = map.values().filter(|s| s.pinned).collect();
        assert_eq!(pinned.len(), 6);
        assert!(map["steam"].pinned && map["steam"].enabled);
        assert_eq!(map["steam"].state, ServiceState::Waiting);
    }

    #[test]
    fn prefs_and_profile_results_override_defaults() {
        let cat = load_embedded_catalog().unwrap();
        let mut prefs = UserPrefs::default();
        prefs.pinned.insert("steam".into(), false);
        let mut prof = ProfileRecord::default();
        prof.results.insert(
            "steam".into(),
            ScanResult {
                state: ServiceState::Ok,
                strategy_id: Some("tls-t0-multisplit-1-midsld".into()),
                classification: Some(BlockClassification::DpiSni),
                dns_blocked: true,
                checked_at: Utc::now(),
            },
        );
        let map = derive_services(&cat, "VN", &prefs, Some(&prof));
        assert!(!map["steam"].pinned);
        assert_eq!(map["steam"].state, ServiceState::Ok);
        assert_eq!(
            map["steam"].strategy_id.as_deref(),
            Some("tls-t0-multisplit-1-midsld")
        );
    }

    #[test]
    fn state_roundtrips_through_disk() {
        let dir = std::env::temp_dir().join(format!("reopen-state-{}", std::process::id()));
        let path = dir.join("state.json");
        let mut st = PersistedState::default();
        st.bypass_on = true;
        st.current_profile = "abc".into();
        st.profile_mut().country_code = "VN".into();
        st.save(&path).unwrap();
        let back = PersistedState::load(&path);
        assert!(back.bypass_on);
        assert_eq!(back.profile().unwrap().country_code, "VN");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn old_or_partial_state_files_load_with_defaults() {
        let dir = std::env::temp_dir().join(format!("reopen-state-partial-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        // A file from an older version: missing fields everywhere, settings incomplete.
        std::fs::write(&path, br#"{"bypass_on":true,"settings":{"game_mode":false}}"#).unwrap();
        let st = PersistedState::load(&path);
        assert!(st.bypass_on);
        assert!(!st.settings.game_mode);
        assert!(st.settings.auto_check, "missing settings take defaults");
        // Garbage is kept aside, not silently lost.
        std::fs::write(&path, b"{not json").unwrap();
        let st = PersistedState::load(&path);
        assert!(!st.bypass_on);
        assert!(dir.join("state.json.bad").exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
