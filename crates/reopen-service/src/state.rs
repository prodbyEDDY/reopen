//! Persistent service state (`%ProgramData%\Reopen\state.json`) and derivation of the
//! per-service runtime view shown in the UI.

use chrono::{DateTime, Utc};
use reopen_core::catalog::ServiceCatalog;
use reopen_core::files::{backup_path, write_with_backup};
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
    /// kept as `state.json.bad` for diagnostics, and the previous version is used instead.
    pub fn load(path: &Path) -> Self {
        let missing = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
        let read = |p: &Path| std::fs::read(p).map(|bytes| serde_json::from_slice::<PersistedState>(&bytes));
        let mut found = read(path);
        // Held by an antivirus or a backup program, as happens while Windows starts.
        for _ in 0..20 {
            if !found.as_ref().is_err_and(|e| !missing(e)) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            found = read(path);
        }
        match found {
            Ok(Ok(state)) => return state,
            // A first start, or removed by hand to start over.
            Err(e) if missing(&e) => return Self::default(),
            Ok(Err(e)) => {
                tracing::error!("state.json unreadable: {e}");
                // Moved, not copied: the next save must not turn it into the backup.
                let _ = std::fs::rename(path, path.with_extension("json.bad"));
            }
            Err(e) => tracing::error!("state.json not read: {e}"),
        }
        match read(&backup_path(path)) {
            Ok(Ok(state)) => {
                tracing::warn!("settings taken from the previous version of state.json");
                state
            }
            _ => Self::default(),
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        write_with_backup(path, &serde_json::to_vec_pretty(self)?)
    }

    /// Country whose blocks matter: chosen by the user, or the one of the network.
    pub fn country(&self) -> String {
        let valid = |c: &String| c.len() == 2;
        self.settings
            .country_override
            .clone()
            .filter(valid)
            .or_else(|| self.profile().map(|r| r.country_code.clone()).filter(valid))
            .unwrap_or_else(|| "RU".to_string())
    }

    /// A new network of a provider that was scanned before (another router, another city) starts
    /// with the results from there: the filters are the provider's. Returns `true` if it did.
    pub fn inherit_results(&mut self) -> bool {
        let Some(own) = self.profile() else { return false };
        if own.asn.is_none() || !own.results.is_empty() || !own.custom_results.is_empty() {
            return false;
        }
        let donor = self
            .profiles
            .iter()
            .filter(|(id, r)| **id != self.current_profile && r.asn == own.asn && !r.results.is_empty())
            .max_by_key(|(_, r)| r.last_scan_at)
            .map(|(_, r)| (r.results.clone(), r.custom_results.clone(), r.last_scan_at));
        let Some((results, custom_results, last_scan_at)) = donor else { return false };
        let own = self.profile_mut();
        own.results = results;
        own.custom_results = custom_results;
        own.last_scan_at = last_scan_at;
        true
    }

    /// Strategies that worked, the most promising for this network first: here, then with the
    /// same provider, then in the same country; the more services one opens the better.
    pub fn known_strategies(&self) -> Vec<String> {
        let here = self.profile();
        let country = self.country();
        let mut score: BTreeMap<&str, u32> = BTreeMap::new();
        for (id, rec) in &self.profiles {
            let weight = if *id == self.current_profile {
                10_000
            } else if rec.asn.is_some() && rec.asn == here.and_then(|r| r.asn) {
                100
            } else if rec.country_code == country {
                1
            } else {
                continue;
            };
            for r in rec.results.values().chain(rec.custom_results.values()) {
                if let (ServiceState::Ok, Some(s)) = (r.state, &r.strategy_id) {
                    *score.entry(s).or_default() += weight;
                }
            }
        }
        let mut ranked: Vec<(&str, u32)> = score.into_iter().collect();
        ranked.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        ranked.into_iter().map(|(s, _)| s.to_string()).collect()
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
        let mut st = PersistedState {
            bypass_on: true,
            current_profile: "abc".into(),
            ..Default::default()
        };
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

    #[test]
    fn a_damaged_file_is_replaced_by_the_previous_version() {
        let dir = std::env::temp_dir().join(format!("reopen-state-backup-{}", std::process::id()));
        let path = dir.join("state.json");
        let mut st = PersistedState { bypass_on: true, ..Default::default() };
        st.save(&path).unwrap();
        st.vpn_on = true;
        st.save(&path).unwrap();
        std::fs::write(&path, vec![0u8; 512]).unwrap(); // typical after a power cut
        let back = PersistedState::load(&path);
        assert!(back.bypass_on && !back.vpn_on);
        // Saving and damaging again must not lose the good copy.
        back.save(&path).unwrap();
        back.save(&path).unwrap();
        std::fs::write(&path, b"").unwrap();
        assert!(PersistedState::load(&path).bypass_on);
        // Deleted on purpose: a clean start, no matter what the backup says.
        std::fs::write(&path, b"{}").unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(!PersistedState::load(&path).bypass_on);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn result(state: ServiceState, strategy: &str) -> ScanResult {
        ScanResult {
            state,
            strategy_id: (!strategy.is_empty()).then(|| strategy.to_string()),
            classification: None,
            dns_blocked: false,
            checked_at: Utc::now(),
        }
    }

    fn network(country: &str, asn: Option<u32>, days_ago: i64, results: &[(&str, &str)]) -> ProfileRecord {
        ProfileRecord {
            country_code: country.into(),
            asn,
            last_scan_at: (!results.is_empty()).then(|| Utc::now() - chrono::Duration::days(days_ago)),
            results: results.iter().map(|(id, s)| (id.to_string(), result(ServiceState::Ok, s))).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_new_router_of_a_known_provider_starts_with_its_results() {
        let mut st = PersistedState { current_profile: "new".into(), ..Default::default() };
        st.profiles.insert("old".into(), network("VN", Some(64500), 30, &[("steam", "a")]));
        st.profiles.insert("recent".into(), network("VN", Some(64500), 2, &[("steam", "b")]));
        st.profiles.insert("other".into(), network("VN", Some(64501), 0, &[("steam", "c")]));
        st.profiles.insert("new".into(), network("VN", None, 0, &[]));
        assert!(!st.inherit_results(), "the provider is not known yet");
        st.profile_mut().asn = Some(64500);
        assert!(st.inherit_results());
        assert_eq!(st.profile().unwrap().results["steam"].strategy_id.as_deref(), Some("b"));
        assert!(!st.inherit_results(), "own results are never replaced");
        st.current_profile = "abroad".into();
        st.profiles.insert("abroad".into(), network("DE", Some(64999), 0, &[]));
        assert!(!st.inherit_results());
    }

    #[test]
    fn strategies_that_worked_nearby_come_first() {
        let mut st = PersistedState { current_profile: "here".into(), ..Default::default() };
        st.profiles.insert("here".into(), network("RU", Some(1), 0, &[("a", "mine")]));
        st.profiles.insert("isp".into(), network("RU", Some(1), 0, &[("a", "isp"), ("b", "isp")]));
        st.profiles.insert("city".into(), network("RU", Some(2), 0, &[("a", "city"), ("b", "city"), ("c", "city")]));
        st.profiles.insert("abroad".into(), network("VN", Some(3), 0, &[("a", "abroad")]));
        assert_eq!(st.known_strategies(), ["mine", "isp", "city"]);
        st.profile_mut().results.insert("x".into(), result(ServiceState::Failed, "failed"));
        assert!(!st.known_strategies().contains(&"failed".to_string()));
        assert!(PersistedState::default().known_strategies().is_empty());
    }
}
