use crate::dpapi;
use crate::engine::{Engine, StopButton};
use crate::paths::Paths;
use crate::state::{derive_custom_domains, derive_services, PersistedState};
use chrono::Utc;
use reopen_core::diagnostics::export_diagnostics_zip;
use reopen_core::domain::validate_custom_domain;
use reopen_core::files::{backup_path, write_with_backup};
use reopen_core::redact::redact_secrets;
use reopen_core::vpn_parser::{
    check_singbox_compat, fetch_subscription_with_ua_rotation, normalize_server,
    parse_subscription_body, parse_vpn_uri, unwrap_deep_link, VpnParseError, VpnServerConfig,
};
use reopen_ipc::{
    AppSettings, CustomDomainEntry, ErrorCode, NetworkProfileSummary, RpcEnvelope, RpcError,
    RpcRequest, RpcResponse, ScanScope, ServiceEvent, ServiceRoute, ServiceState,
    SubscriptionInfo, SystemStatus, MAX_FRAME_BYTES,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, RwLock};
use tracing::info;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VpnVaultPayload {
    pub subscription_url: Option<String>,
    pub servers: Vec<VpnServerConfig>,
}

pub struct ServiceStateStore {
    /// The view sent to the UI. Derived from `persisted` + runtime facts.
    pub status: RwLock<SystemStatus>,
    /// Source of truth for settings, user choices, scan results per network.
    /// Lock order: `persisted` before `status`.
    pub persisted: RwLock<PersistedState>,
    pub events: broadcast::Sender<ServiceEvent>,
    pub logs: RwLock<Vec<String>>,
    /// Stops the scan the user started.
    pub scan_cancel: StopButton,
    /// DPAPI-encrypted VPN vault (UUIDs, passwords, subscription URLs — never stored plaintext in status/logs)
    pub encrypted_vpn_vault: RwLock<Option<Vec<u8>>>,
    pub engine: Arc<Engine>,
    persist_enabled: bool,
    persist_lock: tokio::sync::Mutex<()>,
}

fn vpn_error_code(e: &VpnParseError) -> ErrorCode {
    match e {
        VpnParseError::EncryptedHappFormat => ErrorCode::VpnHappEncrypted,
        _ => ErrorCode::VpnParseError,
    }
}

/// The encrypted VPN data; the previous version when the file is damaged.
fn read_vault(path: &std::path::Path) -> Option<Vec<u8>> {
    let usable = |p: &std::path::Path| {
        let cipher = std::fs::read(p).ok()?;
        let plain = dpapi::unprotect_bytes(&cipher).ok()?;
        serde_json::from_slice::<VpnVaultPayload>(&plain).ok()?;
        Some(cipher)
    };
    if !path.exists() {
        return None;
    }
    usable(path).or_else(|| {
        tracing::error!("VPN data is damaged; trying the previous version");
        usable(&backup_path(path))
    })
}

/// Last lines of the log file: it also tells about earlier runs and crashes.
fn log_tail(path: &std::path::Path) -> Vec<String> {
    const LIMIT: u64 = 256 * 1024;
    use std::io::{Read, Seek, SeekFrom};
    let read = || {
        let mut file = std::fs::File::open(path)?;
        let len = file.metadata()?.len();
        file.seek(SeekFrom::Start(len.saturating_sub(LIMIT)))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok::<_, std::io::Error>((bytes, len > LIMIT))
    };
    let Ok((bytes, is_part)) = read() else { return Vec::new() };
    // The first line may be only the end of one.
    String::from_utf8_lossy(&bytes).lines().skip(usize::from(is_part)).map(|l| format!("[file] {l}")).collect()
}

fn to_json<T: Serialize>(v: &T) -> Result<serde_json::Value, RpcError> {
    serde_json::to_value(v).map_err(|_| RpcError::new(ErrorCode::Internal, None))
}

impl ServiceStateStore {
    fn empty_status(app_version: &str, catalog_version: &str) -> SystemStatus {
        SystemStatus {
            bypass_on: false,
            vpn_on: false,
            vpn_configured: false,
            scanning: false,
            first_run: true,
            offline: false,
            whitelist_mode: false,
            game_pause_active: None,
            missing_binaries: Vec::new(),
            conflicts: Vec::new(),
            network: NetworkProfileSummary {
                profile_id: String::new(),
                country_code: String::new(),
                isp: String::new(),
                asn: None,
                last_scan_at: None,
                is_new_network: false,
            },
            services: BTreeMap::new(),
            custom_domains: Vec::new(),
            vpn_servers: Vec::new(),
            subscription: None,
            settings: AppSettings::default(),
            app_version: app_version.to_string(),
            catalog_version: catalog_version.to_string(),
            bypass_error: None,
            vpn_error: None,
        }
    }

    fn build(paths: Paths, live: bool, persisted: PersistedState, vault: Option<Vec<u8>>) -> Arc<Self> {
        let (tx, _) = broadcast::channel(256);
        let engine = Arc::new(Engine::new(paths, live));
        let status = Self::empty_status(env!("CARGO_PKG_VERSION"), &engine.catalog.version);
        Arc::new(Self {
            status: RwLock::new(status),
            persisted: RwLock::new(persisted),
            events: tx,
            logs: RwLock::new(Vec::new()),
            scan_cancel: StopButton::default(),
            encrypted_vpn_vault: RwLock::new(vault),
            engine,
            persist_enabled: live,
            persist_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// In-memory store without side effects (unit tests, `--console` dry runs).
    pub fn new() -> Arc<Self> {
        let store = Self::build(Paths::detect(), false, PersistedState::default(), None);
        if let Ok(mut st) = store.status.try_write() {
            if let Ok(p) = store.persisted.try_read() {
                Self::derive_into(&store.engine, &p, &mut st);
            }
        }
        store
    }

    /// Production store: loads `state.json` and the DPAPI vault from `%ProgramData%\Reopen`.
    pub fn open(paths: Paths) -> Arc<Self> {
        let persisted = PersistedState::load(&paths.state_file());
        let vault = read_vault(&paths.vault_file());
        let store = Self::build(paths, true, persisted, vault);
        if let Ok(mut st) = store.status.try_write() {
            if let Ok(p) = store.persisted.try_read() {
                Self::derive_into(&store.engine, &p, &mut st);
            }
        }
        store
    }

    fn derive_into(engine: &Engine, p: &PersistedState, st: &mut SystemStatus) {
        let country = p.country();
        st.services = derive_services(&engine.catalog, &country, &p.prefs, p.profile());
        st.custom_domains = derive_custom_domains(&p.custom_domains, p.profile());
        st.settings = p.settings.clone();
        st.bypass_on = p.bypass_on;
        st.vpn_on = p.vpn_on;
        st.first_run = p.first_run;
        st.subscription = p.subscription.clone();
        st.vpn_servers = p.vpn_servers.clone();
        st.vpn_configured = !p.vpn_servers.is_empty();
        let rec = p.profile();
        st.network.profile_id = p.current_profile.clone();
        st.network.country_code = rec.map(|r| r.country_code.clone()).unwrap_or_default();
        st.network.isp = rec.map(|r| r.isp.clone()).unwrap_or_default();
        st.network.asn = rec.and_then(|r| r.asn);
        st.network.last_scan_at = rec.and_then(|r| r.last_scan_at);
    }

    /// Recomputes the UI view from the persisted state, then applies `f` for runtime facts.
    pub async fn rebuild_view(&self, f: impl FnOnce(&mut SystemStatus)) {
        let p = self.persisted.read().await;
        let mut st = self.status.write().await;
        Self::derive_into(&self.engine, &p, &mut st);
        f(&mut st);
    }

    pub async fn persist(&self) {
        if !self.persist_enabled {
            return;
        }
        // One writer at a time, and always the newest copy (no older snapshot landing last).
        let _w = self.persist_lock.lock().await;
        let p = self.persisted.read().await.clone();
        let path = self.engine.paths.state_file();
        if let Err(e) = tokio::task::spawn_blocking(move || p.save(&path)).await.unwrap_or_else(|e| {
            Err(std::io::Error::other(e.to_string()))
        }) {
            tracing::error!("failed to persist state: {e}");
        }
    }

    /// The status as the app shows it: with the services that a background check is working on.
    async fn shown_status(&self) -> SystemStatus {
        let mut st = self.status.read().await.clone();
        for key in self.engine.repicking() {
            let state = match key.strip_prefix("domain:") {
                Some(domain) => {
                    st.custom_domains.iter_mut().find(|d| d.domain == domain).map(|d| &mut d.state)
                }
                None => st.services.get_mut(&key).map(|s| &mut s.state),
            };
            if let Some(state) = state {
                *state = ServiceState::Scanning;
            }
        }
        st
    }

    pub async fn broadcast_status(&self) {
        let _ = self.events.send(ServiceEvent::StatusChanged(self.shown_status().await));
    }

    async fn snapshot_json(&self) -> Result<serde_json::Value, RpcError> {
        to_json(&self.shown_status().await)
    }

    /// Standard tail of every mutating RPC: rebuild view, save, notify, reconcile engine.
    async fn commit(self: &Arc<Self>) -> Result<serde_json::Value, RpcError> {
        self.rebuild_view(|_| {}).await;
        self.persist().await;
        self.broadcast_status().await;
        let me = Arc::clone(self);
        // Reconcile in the background: starting winws2 / sing-box can take seconds.
        tokio::spawn(async move { me.engine.reconcile(&me).await });
        self.snapshot_json().await
    }

    /// Marks the start of a scan. Returns `false` if one is already running.
    pub async fn begin_scan(&self) -> bool {
        let mut st = self.status.write().await;
        if st.scanning {
            return false;
        }
        st.scanning = true;
        self.scan_cancel.reset();
        true
    }

    pub async fn save_vpn_vault(&self, payload: &VpnVaultPayload) -> Result<(), RpcError> {
        let raw = serde_json::to_vec(payload)
            .map_err(|_| RpcError::new(ErrorCode::Internal, None))?;
        let protected = dpapi::protect_bytes(&raw)
            .map_err(|_| RpcError::new(ErrorCode::Internal, None))?;
        if self.persist_enabled {
            write_with_backup(&self.engine.paths.vault_file(), &protected)
                .map_err(|_| RpcError::new(ErrorCode::Internal, None))?;
        }
        *self.encrypted_vpn_vault.write().await = Some(protected);
        Ok(())
    }

    pub async fn clear_vpn_vault(&self) {
        *self.encrypted_vpn_vault.write().await = None;
        if self.persist_enabled {
            let path = self.engine.paths.vault_file();
            let _ = std::fs::remove_file(backup_path(&path));
            let _ = std::fs::remove_file(path);
        }
    }

    pub async fn load_vpn_vault(&self) -> Option<VpnVaultPayload> {
        let guard = self.encrypted_vpn_vault.read().await;
        let cipher = guard.as_ref()?;
        let plain = dpapi::unprotect_bytes(cipher).ok()?;
        serde_json::from_slice(&plain).ok()
    }

    pub async fn log_redacted(&self, level: &str, raw_msg: &str) {
        let custom: Vec<String> = {
            let st = self.status.read().await;
            st.custom_domains.iter().map(|d| d.domain.clone()).collect()
        };
        let safe = redact_secrets(raw_msg, &custom);
        let entry = format!("[{}][{}] {}", Utc::now().to_rfc3339(), level, safe);
        match level {
            "error" => tracing::error!("{safe}"),
            "warn" => tracing::warn!("{safe}"),
            _ => tracing::info!("{safe}"),
        }
        {
            let mut logs = self.logs.write().await;
            if logs.len() >= 1000 {
                logs.remove(0);
            }
            logs.push(entry);
        }
        let _ = self.events.send(ServiceEvent::LogLine {
            level: level.to_string(),
            timestamp: Utc::now(),
            message: safe,
        });
    }

    pub async fn handle_request(self: &Arc<Self>, env: RpcEnvelope) -> RpcResponse {
        let id = env.id;
        match self.dispatch(env.request).await {
            Ok(val) => RpcResponse {
                id,
                result: Some(val),
                error: None,
            },
            Err(err) => RpcResponse {
                id,
                result: None,
                error: Some(err),
            },
        }
    }

    fn known_service(&self, id: &str) -> Result<(), RpcError> {
        if self.engine.service(id).is_some() {
            Ok(())
        } else {
            Err(RpcError::new(ErrorCode::InvalidArgument, None))
        }
    }

    async fn apply_vault(self: &Arc<Self>, vault: VpnVaultPayload, sub_info: Option<SubscriptionInfo>) -> Result<serde_json::Value, RpcError> {
        if vault.servers.is_empty() {
            return Err(RpcError::new(ErrorCode::VpnParseError, None));
        }
        self.save_vpn_vault(&vault).await?;
        let auto = self.persisted.read().await.settings.vpn_auto_fastest;
        {
            let mut p = self.persisted.write().await;
            let prev_selected = p
                .vpn_servers
                .iter()
                .find(|s| s.selected)
                .map(|s| s.id.clone());
            p.vpn_servers = vault
                .servers
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let selected = match &prev_selected {
                        Some(id) if !auto => &s.id == id,
                        _ => i == 0,
                    };
                    s.to_summary(selected, None)
                })
                .collect();
            if let Some(si) = sub_info {
                p.subscription = Some(si);
            }
        }
        self.log_redacted(
            "info",
            &format!("Imported {} VPN server(s) into DPAPI vault", vault.servers.len()),
        )
        .await;
        let out = self.commit().await;
        let me = Arc::clone(self);
        tokio::spawn(async move {
            let _ = me.engine.measure_pings(&me).await;
        });
        out
    }

    async fn dispatch(self: &Arc<Self>, req: RpcRequest) -> Result<serde_json::Value, RpcError> {
        match req {
            RpcRequest::GetStatus => self.snapshot_json().await,
            RpcRequest::GetSettings => {
                let settings = self.persisted.read().await.settings.clone();
                to_json(&settings)
            }
            RpcRequest::SetSettings { settings } => {
                if let Some(c) = &settings.country_override {
                    if c.len() != 2 || !c.chars().all(|ch| ch.is_ascii_uppercase()) {
                        return Err(RpcError::new(ErrorCode::InvalidArgument, None));
                    }
                }
                if !matches!(settings.language.as_str(), "auto" | "ru" | "en")
                    || !matches!(settings.update_mode.as_str(), "auto" | "notify")
                {
                    return Err(RpcError::new(ErrorCode::InvalidArgument, None));
                }
                self.persisted.write().await.settings = settings;
                self.commit().await
            }
            RpcRequest::SetBypass { on } => {
                self.log_redacted("info", &format!("setBypass({on})")).await;
                {
                    let mut p = self.persisted.write().await;
                    p.bypass_on = on;
                }
                if on {
                    // Manual "on" overrides the game pause until that anti-cheat exits.
                    let paused_by = self.status.write().await.game_pause_active.take();
                    if paused_by.is_some() {
                        self.engine.set_game_override(paused_by);
                    }
                    // Re-check files (antivirus may have restored or removed them since start).
                    if self.engine.live && !self.engine.refresh_missing(self).await {
                        self.persisted.write().await.bypass_on = false;
                        return Err(RpcError::new(ErrorCode::BinaryIntegrityFailed, None));
                    }
                    // See whether everything opens, without waiting for the next round.
                    self.engine.check_services_soon(Duration::from_secs(10));
                }
                self.commit().await
            }
            RpcRequest::SetVpn { on } => {
                self.log_redacted("info", &format!("setVpn({on})")).await;
                {
                    let mut p = self.persisted.write().await;
                    if on && p.vpn_servers.is_empty() {
                        return Err(RpcError::new(ErrorCode::VpnParseError, None));
                    }
                    p.vpn_on = on;
                }
                self.commit().await
            }
            RpcRequest::AddCustomDomain { domain } => {
                let normalized = validate_custom_domain(&domain)
                    .map_err(|_| RpcError::new(ErrorCode::InvalidDomain, None))?;
                {
                    let mut p = self.persisted.write().await;
                    if p.custom_domains.len() >= 200 {
                        return Err(RpcError::new(ErrorCode::InvalidArgument, None));
                    }
                    if !p.custom_domains.iter().any(|d| d.domain == normalized) {
                        p.custom_domains.push(CustomDomainEntry {
                            domain: normalized,
                            route: ServiceRoute::Bypass,
                            enabled: true,
                            state: ServiceState::Waiting,
                            strategy_id: None,
                        });
                    }
                }
                self.log_redacted("info", "Added custom domain (redacted)").await;
                self.commit().await
            }
            RpcRequest::RemoveCustomDomain { domain } => {
                let normalized = validate_custom_domain(&domain)
                    .map_err(|_| RpcError::new(ErrorCode::InvalidDomain, None))?;
                {
                    let mut p = self.persisted.write().await;
                    p.custom_domains.retain(|d| d.domain != normalized);
                    for rec in p.profiles.values_mut() {
                        rec.custom_results.remove(&normalized);
                    }
                }
                self.commit().await
            }
            RpcRequest::SetServiceRoute { service_id, route } => {
                if let Some(domain) = service_id.strip_prefix("domain:") {
                    let mut p = self.persisted.write().await;
                    if let Some(d) = p.custom_domains.iter_mut().find(|d| d.domain == domain) {
                        d.route = route;
                    } else {
                        return Err(RpcError::new(ErrorCode::InvalidArgument, None));
                    }
                } else {
                    self.known_service(&service_id)?;
                    self.persisted.write().await.prefs.routes.insert(service_id, route);
                }
                self.commit().await
            }
            RpcRequest::SetServiceEnabled {
                service_id,
                enabled,
            } => {
                if let Some(domain) = service_id.strip_prefix("domain:") {
                    let mut p = self.persisted.write().await;
                    if let Some(d) = p.custom_domains.iter_mut().find(|d| d.domain == domain) {
                        d.enabled = enabled;
                    } else {
                        return Err(RpcError::new(ErrorCode::InvalidArgument, None));
                    }
                } else {
                    self.known_service(&service_id)?;
                    self.persisted.write().await.prefs.enabled.insert(service_id, enabled);
                }
                self.commit().await
            }
            RpcRequest::SetServicePinned { service_id, pinned } => {
                self.known_service(&service_id)?;
                self.persisted.write().await.prefs.pinned.insert(service_id, pinned);
                self.commit().await
            }
            RpcRequest::SetDnsMode { mode } => {
                self.persisted.write().await.settings.dns_mode = mode;
                self.commit().await
            }
            RpcRequest::SetVpnScope { scope, ru_direct } => {
                {
                    let mut p = self.persisted.write().await;
                    p.settings.vpn_scope = scope;
                    p.settings.vpn_ru_direct = ru_direct;
                }
                self.commit().await
            }
            RpcRequest::StartScan {
                scope,
                depth,
                service_id,
                ignore_conflicts,
            } => {
                {
                    let st = self.status.read().await;
                    // The anti-cheat of a running game objects to the driver that a scan needs.
                    if st.game_pause_active.is_some() {
                        return Err(RpcError::new(ErrorCode::GamePaused, None));
                    }
                    if !ignore_conflicts && !st.conflicts.is_empty() {
                        return Err(RpcError::new(ErrorCode::ConflictDetected, None));
                    }
                }
                if self.engine.live && !self.engine.refresh_missing(self).await {
                    return Err(RpcError::new(ErrorCode::BinaryIntegrityFailed, None));
                }
                if let (ScanScope::Single, Some(id)) = (scope, service_id.as_deref()) {
                    if !id.starts_with("domain:") {
                        self.known_service(id)?;
                    }
                }
                if !self.engine.live {
                    return Err(RpcError::new(ErrorCode::ServiceUnavailable, None));
                }
                if !self.begin_scan().await {
                    return self.snapshot_json().await;
                }
                self.broadcast_status().await;
                let store = Arc::clone(self);
                tokio::spawn(async move {
                    let scan = {
                        let store = Arc::clone(&store);
                        tokio::spawn(async move {
                            store.engine.run_scan(&store, scope, depth, service_id).await;
                        })
                    };
                    if let Err(e) = scan.await {
                        // A bug in a scan must not leave the app "scanning" for ever.
                        store.log_redacted("error", &format!("Scan failed: {e}")).await;
                        store.status.write().await.scanning = false;
                        store.broadcast_status().await;
                        store.engine.reconcile(&store).await;
                    }
                });
                self.snapshot_json().await
            }
            RpcRequest::CancelScan => {
                self.scan_cancel.press();
                self.snapshot_json().await
            }
            RpcRequest::ImportVpn { link_or_url } => {
                // Never log raw link_or_url!
                let unwrapped = unwrap_deep_link(&link_or_url).map_err(|e| RpcError::new(vpn_error_code(&e), None))?;
                let mut vault = self.load_vpn_vault().await.unwrap_or_default();
                let mut sub_info = None;
                if unwrapped.starts_with("http://") || unwrapped.starts_with("https://") {
                    let client = reqwest::Client::builder()
                        .timeout(std::time::Duration::from_secs(20))
                        .build()
                        .unwrap_or_default();
                    let parsed = fetch_subscription_with_ua_rotation(&client, &unwrapped)
                        .await
                        .map_err(|e| RpcError::new(vpn_error_code(&e), None))?;
                    vault.subscription_url = Some(unwrapped.clone());
                    vault.servers = parsed.servers;
                    let fallback = url::Url::parse(&unwrapped)
                        .ok()
                        .and_then(|u| u.host_str().map(String::from))
                        .unwrap_or_else(|| "Subscription".into());
                    sub_info = Some(parsed.meta.to_info("primary", &fallback));
                } else if let Ok(single) = parse_vpn_uri(&unwrapped) {
                    // A server sing-box would refuse must not break the whole VPN config.
                    let single = normalize_server(single);
                    check_singbox_compat(&single)
                        .map_err(|e| RpcError::new(vpn_error_code(&e), None))?;
                    if !vault.servers.iter().any(|s| s.id == single.id) {
                        vault.servers.push(single);
                    }
                } else {
                    let batch = parse_subscription_body(&unwrapped)
                        .map_err(|e| RpcError::new(vpn_error_code(&e), None))?;
                    vault.servers = batch;
                }
                self.apply_vault(vault, sub_info).await
            }
            RpcRequest::RefreshSubscription { id } => {
                let mut vault = self
                    .load_vpn_vault()
                    .await
                    .ok_or_else(|| RpcError::new(ErrorCode::VpnParseError, None))?;
                let sub_url = vault
                    .subscription_url
                    .clone()
                    .ok_or_else(|| RpcError::new(ErrorCode::VpnParseError, None))?;
                let client = reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(20))
                    .build()
                    .unwrap_or_default();
                let parsed = fetch_subscription_with_ua_rotation(&client, &sub_url)
                    .await
                    .map_err(|e| RpcError::new(vpn_error_code(&e), None))?;
                vault.servers = parsed.servers;
                let fallback = url::Url::parse(&sub_url)
                    .ok()
                    .and_then(|u| u.host_str().map(String::from))
                    .unwrap_or_else(|| "Subscription".into());
                let sub_info = parsed.meta.to_info(&id, &fallback);
                self.log_redacted("info", "Subscription refreshed").await;
                self.apply_vault(vault, Some(sub_info)).await
            }
            RpcRequest::SelectServer { id } => {
                {
                    let mut p = self.persisted.write().await;
                    if id == "auto" {
                        p.settings.vpn_auto_fastest = true;
                    } else {
                        if !p.vpn_servers.iter().any(|s| s.id == id) {
                            return Err(RpcError::new(ErrorCode::InvalidArgument, None));
                        }
                        p.settings.vpn_auto_fastest = false;
                        for s in &mut p.vpn_servers {
                            s.selected = s.id == id;
                        }
                    }
                }
                self.commit().await
            }
            RpcRequest::ExportDiagnostics => {
                let ts = Utc::now().format("%Y%m%d-%H%M%S");
                let dir = if self.engine.live {
                    self.engine.paths.diagnostics_dir()
                } else {
                    std::env::temp_dir()
                };
                let _ = std::fs::create_dir_all(&dir);
                let out_path = dir.join(format!("reopen-diagnostics-{ts}.zip"));
                let st = self.status.read().await.clone();
                let mut logs = log_tail(&self.engine.paths.logs_dir().join("service.log"));
                logs.extend(self.logs.read().await.iter().cloned());
                logs.push(format!("[engine] {}", self.engine.running_summary().await));
                logs.extend(self.engine.snapshot_tail().await);
                export_diagnostics_zip(&out_path, &st, &logs)
                    .map_err(|_| RpcError::new(ErrorCode::Internal, None))?;
                let bytes = std::fs::read(&out_path)
                    .map_err(|_| RpcError::new(ErrorCode::Internal, None))?;
                let _ = std::fs::remove_file(&out_path);
                self.log_redacted("info", "Diagnostics archive exported").await;
                use base64::Engine as _;
                Ok(serde_json::json!({
                    "file_name": format!("reopen-diagnostics-{ts}.zip"),
                    "zip_base64": base64::engine::general_purpose::STANDARD.encode(bytes),
                }))
            }
            RpcRequest::ResetAll { keep_vpn } => {
                self.log_redacted("info", "Resetting all Reopen settings").await;
                self.scan_cancel.press();
                self.engine.check_stop.press();
                {
                    let mut p = self.persisted.write().await;
                    let profile = p.current_profile.clone();
                    let country = p.profile().map(|r| (r.country_code.clone(), r.isp.clone(), r.asn));
                    let servers = std::mem::take(&mut p.vpn_servers);
                    let sub = p.subscription.take();
                    *p = PersistedState::default();
                    p.current_profile = profile;
                    if let Some((cc, isp, asn)) = country {
                        let rec = p.profile_mut();
                        rec.country_code = cc;
                        rec.isp = isp;
                        rec.asn = asn;
                    }
                    if keep_vpn {
                        p.vpn_servers = servers;
                        p.subscription = sub;
                    }
                }
                if !keep_vpn {
                    self.clear_vpn_vault().await;
                }
                self.commit().await
            }
            RpcRequest::SubscribeEvents => Ok(serde_json::json!({"subscribed": true})),
        }
    }
}

pub async fn handle_stream<S>(stream: S, store: Arc<ServiceStateStore>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(read_half);
    let mut line = Vec::new();

    loop {
        line.clear();
        // Never more than one frame in memory, however long the line is.
        let mut frame = (&mut reader).take(MAX_FRAME_BYTES as u64 + 1);
        match frame.read_until(b'\n', &mut line).await {
            Ok(0) | Err(_) => break,
            Ok(n) if n > MAX_FRAME_BYTES => {
                let resp = RpcResponse {
                    id: 0,
                    result: None,
                    error: Some(RpcError::new(ErrorCode::InvalidArgument, None)),
                };
                if let Ok(s) = serde_json::to_string(&resp) {
                    let _ = write_half.write_all(format!("{s}\n").as_bytes()).await;
                }
                break;
            }
            Ok(_) => {
                let parsed: Result<RpcEnvelope, _> = serde_json::from_slice(&line);
                let (resp, events) = match parsed {
                    Ok(env) => {
                        // Before the answer, so that nothing that happens in between is missed.
                        let events = matches!(env.request, RpcRequest::SubscribeEvents)
                            .then(|| store.events.subscribe());
                        (store.handle_request(env).await, events)
                    }
                    Err(_) => (
                        RpcResponse {
                            id: 0,
                            result: None,
                            error: Some(RpcError::new(ErrorCode::InvalidArgument, None)),
                        },
                        None,
                    ),
                };

                if let Ok(s) = serde_json::to_string(&resp) {
                    if write_half.write_all(format!("{s}\n").as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = write_half.flush().await;
                }

                if let Some(mut rx) = events {
                    loop {
                        let evt = match rx.recv().await {
                            Ok(evt) => evt,
                            // Slow client: skip the backlog and send the current state instead.
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                ServiceEvent::StatusChanged(store.shown_status().await)
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        };
                        if let Ok(s) = serde_json::to_string(&evt) {
                            if write_half.write_all(format!("{s}\n").as_bytes()).await.is_err() {
                                break;
                            }
                            let _ = write_half.flush().await;
                        }
                    }
                    break;
                }
            }
        }
    }
}

#[cfg(windows)]
pub async fn run_named_pipe_server(
    pipe_name: &str,
    owner_sid: Option<&str>,
    store: Arc<ServiceStateStore>,
) -> std::io::Result<()> {
    use crate::acl::{build_pipe_sddl, SecurityDescriptorGuard};
    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;

    let sddl = build_pipe_sddl(owner_sid)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let sd = SecurityDescriptorGuard::from_sddl(&sddl)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;

    let mut sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr(),
        bInheritHandle: 0,
    };

    let mut first = true;
    info!("Listening on protected named pipe {}", pipe_name);

    // A failed create/connect (client gone before we accepted, too many instances, the name
    // briefly taken) must never stop the service: log, back off a little, keep listening.
    let mut failures: u32 = 0;
    loop {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first);
        let server = match unsafe {
            opts.create_with_security_attributes_raw(pipe_name, &mut sa as *mut _ as *mut _)
        } {
            Ok(s) => {
                first = false;
                s
            }
            Err(e) => {
                failures += 1;
                tracing::warn!("pipe create failed ({failures}): {e}");
                tokio::time::sleep(std::time::Duration::from_millis((200 * failures as u64).min(5_000))).await;
                continue;
            }
        };
        if let Err(e) = server.connect().await {
            tracing::debug!("pipe connect failed: {e}");
            continue;
        }
        failures = 0;
        let st = Arc::clone(&store);
        tokio::spawn(async move {
            handle_stream(server, st).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ipc_stream_roundtrip_and_negative_tests() {
        let store = ServiceStateStore::new();
        let (mut client, server) = tokio::io::duplex(8192);
        let srv_store = Arc::clone(&store);
        tokio::spawn(async move {
            handle_stream(server, srv_store).await;
        });

        // 1. Rejects arbitrary / unknown RPC method
        client
            .write_all(b"{\"id\":1,\"method\":\"runShell\",\"params\":{\"cmd\":\"whoami\"}}\n")
            .await
            .unwrap();
        let mut reader = BufReader::new(client);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let resp: RpcResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(resp.error.unwrap().code, ErrorCode::InvalidArgument);

        // 2. Rejects command-injection custom domain
        let mut client = reader.into_inner();
        let bad_dom = serde_json::to_string(&RpcEnvelope {
            id: 2,
            request: RpcRequest::AddCustomDomain {
                domain: "evil.com; calc.exe".into(),
            },
        })
        .unwrap();
        client.write_all(format!("{bad_dom}\n").as_bytes()).await.unwrap();
        let mut reader = BufReader::new(client);
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let resp: RpcResponse = serde_json::from_str(&line).unwrap();
        assert_eq!(resp.error.unwrap().code, ErrorCode::InvalidDomain);

        // 3. Accepts valid domain and toggles bypass
        let mut client = reader.into_inner();
        let ok_dom = serde_json::to_string(&RpcEnvelope {
            id: 3,
            request: RpcRequest::AddCustomDomain {
                domain: "Example.ORG".into(),
            },
        })
        .unwrap();
        client.write_all(format!("{ok_dom}\n").as_bytes()).await.unwrap();
        let mut reader = BufReader::new(client);
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let resp: RpcResponse = serde_json::from_str(&line).unwrap();
        assert!(resp.error.is_none());
        let st: SystemStatus = serde_json::from_value(resp.result.unwrap()).unwrap();
        assert_eq!(st.custom_domains[0].domain, "example.org");
    }

    #[tokio::test]
    async fn an_endless_line_is_refused_without_reading_it_all() {
        let store = ServiceStateStore::new();
        let (client, server) = tokio::io::duplex(8192);
        let served = tokio::spawn(handle_stream(server, store));
        let (read, mut write) = tokio::io::split(client);
        let flood = tokio::spawn(async move {
            let chunk = vec![b'x'; 64 * 1024];
            // Ends with an error as soon as the server hangs up.
            while write.write_all(&chunk).await.is_ok() {}
        });
        let mut answer = String::new();
        BufReader::new(read).read_line(&mut answer).await.unwrap();
        let resp: RpcResponse = serde_json::from_str(&answer).unwrap();
        assert_eq!(resp.error.unwrap().code, ErrorCode::InvalidArgument);
        tokio::time::timeout(Duration::from_secs(5), served).await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(5), flood).await.unwrap().unwrap();
    }

    #[test]
    fn damaged_vpn_data_falls_back_to_the_previous_version() {
        let dir = std::env::temp_dir().join(format!("reopen-vault-{}", std::process::id()));
        let path = dir.join("vault.bin");
        assert!(read_vault(&path).is_none());
        let sealed = |url: &str| {
            let payload = VpnVaultPayload { subscription_url: Some(url.into()), servers: Vec::new() };
            dpapi::protect_bytes(&serde_json::to_vec(&payload).unwrap()).unwrap()
        };
        let (first, second) = (sealed("https://one.example"), sealed("https://two.example"));
        write_with_backup(&path, &first).unwrap();
        write_with_backup(&path, &second).unwrap();
        assert_eq!(read_vault(&path), Some(second));
        std::fs::write(&path, vec![0u8; 100]).unwrap();
        assert_eq!(read_vault(&path), Some(first));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn diagnostics_get_the_end_of_the_log_file() {
        let path = std::env::temp_dir().join(format!("reopen-log-tail-{}.log", std::process::id()));
        assert!(log_tail(&path).is_empty());
        std::fs::write(&path, "one\ntwo\n").unwrap();
        assert_eq!(log_tail(&path), ["[file] one", "[file] two"]);
        let long: String = (0..60_000).map(|i| format!("line {i}\n")).collect();
        std::fs::write(&path, &long).unwrap();
        let tail = log_tail(&path);
        assert!(tail.len() < 60_000);
        assert_eq!(tail.last().unwrap(), "[file] line 59999");
        assert!(tail[0].starts_with("[file] line "));
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn logs_never_contain_vpn_secrets_or_custom_domains() {
        let store = ServiceStateStore::new();
        let _ = store
            .handle_request(RpcEnvelope {
                id: 1,
                request: RpcRequest::AddCustomDomain {
                    domain: "secret-user-site.example".into(),
                },
            })
            .await;
        store
            .log_redacted(
                "info",
                "Trying vless://11111111-2222-3333-4444-555555555555@host:443 for secret-user-site.example",
            )
            .await;
        let logs = store.logs.read().await;
        let joined = logs.join("\n");
        assert!(!joined.contains("11111111-2222"));
        assert!(!joined.contains("secret-user-site.example"));
    }

    #[tokio::test]
    async fn scan_is_refused_without_live_engine_and_unknown_services_rejected() {
        let store = ServiceStateStore::new();
        let resp = store
            .handle_request(RpcEnvelope {
                id: 10,
                request: RpcRequest::StartScan {
                    scope: ScanScope::Fast,
                    depth: reopen_ipc::ScanDepth::Fast,
                    service_id: None,
                    ignore_conflicts: true,
                },
            })
            .await;
        assert_eq!(resp.error.unwrap().code, ErrorCode::ServiceUnavailable);
        let resp = store
            .handle_request(RpcEnvelope {
                id: 11,
                request: RpcRequest::SetServicePinned {
                    service_id: "../../evil".into(),
                    pinned: true,
                },
            })
            .await;
        assert_eq!(resp.error.unwrap().code, ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn user_choices_survive_view_rebuild_and_country_switch() {
        let store = ServiceStateStore::new();
        let _ = store
            .handle_request(RpcEnvelope {
                id: 1,
                request: RpcRequest::SetServicePinned {
                    service_id: "steam".into(),
                    pinned: false,
                },
            })
            .await;
        let mut settings = store.persisted.read().await.settings.clone();
        settings.country_override = Some("VN".into());
        let resp = store
            .handle_request(RpcEnvelope {
                id: 2,
                request: RpcRequest::SetSettings { settings },
            })
            .await;
        let st: SystemStatus = serde_json::from_value(resp.result.unwrap()).unwrap();
        assert!(!st.services["steam"].pinned);
        assert!(st.services["steam"].enabled);
        // Bypass toggle is persisted in the view
        let resp = store
            .handle_request(RpcEnvelope { id: 3, request: RpcRequest::SetBypass { on: true } })
            .await;
        let st: SystemStatus = serde_json::from_value(resp.result.unwrap()).unwrap();
        assert!(st.bypass_on);
    }

    #[tokio::test]
    async fn import_vpn_encrypts_with_dpapi_and_never_leaks_secret_to_status_or_logs() {
        let store = ServiceStateStore::new();
        let secret_uuid = "99999999-8888-7777-6666-555555555555";
        let uri = format!(
            "vless://{secret_uuid}@nl-edge.example.com:443?security=reality&pbk=SECRETpbkVALUE0123456789abcdefghijklmnopqrs&sid=ab12&flow=xtls-rprx-vision#NL%20Amsterdam"
        );
        let resp = store
            .handle_request(RpcEnvelope {
                id: 20,
                request: RpcRequest::ImportVpn { link_or_url: uri },
            })
            .await;
        assert!(resp.error.is_none());
        let st: SystemStatus = serde_json::from_value(resp.result.unwrap()).unwrap();
        assert!(st.vpn_configured);
        assert_eq!(st.vpn_servers.len(), 1);
        assert_eq!(st.vpn_servers[0].host, "nl-edge.example.com");
        assert_eq!(st.vpn_servers[0].country_code, "NL");

        // Ensure secrets never appear in SystemStatus JSON or logs
        let status_json = serde_json::to_string(&st).unwrap();
        assert!(!status_json.contains(secret_uuid));
        assert!(!status_json.contains("SECRETpbkVALUE"));
        let logs = store.logs.read().await.join("\n");
        assert!(!logs.contains(secret_uuid));
        assert!(!logs.contains("SECRETpbkVALUE"));

        // Vault must decrypt back via DPAPI
        let vault = store.load_vpn_vault().await.unwrap();
        assert_eq!(vault.servers.len(), 1);
    }
}
