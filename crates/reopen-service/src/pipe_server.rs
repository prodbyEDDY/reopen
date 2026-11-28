use crate::dpapi;
use chrono::Utc;
use reopen_core::catalog::load_embedded_catalog;
use reopen_core::diagnostics::export_diagnostics_zip;
use reopen_core::domain::validate_custom_domain;
use reopen_core::redact::redact_secrets;
use reopen_core::vpn_parser::{
    fetch_subscription_with_ua_rotation, parse_subscription_body, parse_vpn_uri, unwrap_deep_link,
    VpnParseError, VpnServerConfig,
};
use reopen_ipc::{
    AppSettings, CustomDomainEntry, ErrorCode, NetworkProfileSummary, RpcEnvelope, RpcError,
    RpcRequest, RpcResponse, ScanDepth, ScanScope, ServiceEvent, ServiceRoute,
    ServiceRuntimeStatus, ServiceState, SystemStatus, MAX_FRAME_BYTES,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, RwLock};
use tracing::info;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VpnVaultPayload {
    pub subscription_url: Option<String>,
    pub servers: Vec<VpnServerConfig>,
}

pub struct ServiceStateStore {
    pub status: RwLock<SystemStatus>,
    pub events: broadcast::Sender<ServiceEvent>,
    pub logs: RwLock<Vec<String>>,
    pub scan_cancel: Arc<AtomicBool>,
    /// DPAPI-encrypted VPN vault (UUIDs, passwords, subscription URLs — never stored plaintext in status/logs)
    pub encrypted_vpn_vault: RwLock<Option<Vec<u8>>>,
}

impl ServiceStateStore {
    fn build_services_map(country: &str) -> (String, BTreeMap<String, ServiceRuntimeStatus>) {
        let mut map = BTreeMap::new();
        let mut version = "2026-11-28".to_string();
        if let Ok(cat) = load_embedded_catalog() {
            version = cat.version.clone();
            for svc in &cat.services {
                let reg = svc.regions.get(country);
                let is_vpn_only = reg.map(|r| r.is_vpn_only()).unwrap_or(false);
                let pinned = reg.and_then(|r| r.pin_rank).map(|r| r <= 6).unwrap_or(false);
                let state = if let Some(r) = reg {
                    if r.block == "geo_block" {
                        ServiceState::GeoBlock
                    } else if r.block == "ip_block" {
                        ServiceState::NeedVpn
                    } else {
                        ServiceState::Waiting
                    }
                } else {
                    ServiceState::Waiting
                };
                map.insert(
                    svc.id.clone(),
                    ServiceRuntimeStatus {
                        id: svc.id.clone(),
                        state,
                        route: if is_vpn_only {
                            ServiceRoute::Vpn
                        } else {
                            ServiceRoute::Bypass
                        },
                        enabled: pinned && !is_vpn_only,
                        pinned,
                        strategy_id: None,
                        classification: None,
                        last_checked: None,
                    },
                );
            }
        }
        (version, map)
    }

    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(128);
        let default_country = "VN";
        let (catalog_version, services) = Self::build_services_map(default_country);
        let initial = SystemStatus {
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
                profile_id: "default".into(),
                country_code: default_country.into(),
                isp: "Your ISP".into(),
                asn: None,
                last_scan_at: None,
                is_new_network: false,
            },
            services,
            custom_domains: Vec::new(),
            vpn_servers: Vec::new(),
            subscription: None,
            settings: AppSettings::default(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            catalog_version,
        };
        Arc::new(Self {
            status: RwLock::new(initial),
            events: tx,
            logs: RwLock::new(Vec::new()),
            scan_cancel: Arc::new(AtomicBool::new(false)),
            encrypted_vpn_vault: RwLock::new(None),
        })
    }

    pub async fn save_vpn_vault(&self, payload: &VpnVaultPayload) -> Result<(), RpcError> {
        let raw = serde_json::to_vec(payload)
            .map_err(|_| RpcError::new(ErrorCode::Internal, None))?;
        let protected = dpapi::protect_bytes(&raw)
            .map_err(|_| RpcError::new(ErrorCode::Internal, None))?;
        *self.encrypted_vpn_vault.write().await = Some(protected);
        Ok(())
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

    async fn dispatch(self: &Arc<Self>, req: RpcRequest) -> Result<serde_json::Value, RpcError> {
        match req {
            RpcRequest::GetStatus => {
                let st = self.status.read().await.clone();
                Ok(serde_json::to_value(st).unwrap())
            }
            RpcRequest::GetSettings => {
                let settings = self.status.read().await.settings.clone();
                Ok(serde_json::to_value(settings).unwrap())
            }
            RpcRequest::SetSettings { settings } => {
                let mut st = self.status.write().await;
                let prev_override = st.settings.country_override.clone();
                st.settings = settings;
                if prev_override != st.settings.country_override {
                    let effective = st
                        .settings
                        .country_override
                        .as_deref()
                        .unwrap_or(&st.network.country_code)
                        .to_string();
                    let (_, rebuilt) = Self::build_services_map(&effective);
                    st.services = rebuilt;
                }
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::SetBypass { on } => {
                self.log_redacted("info", &format!("setBypass({})", on)).await;
                let mut st = self.status.write().await;
                st.bypass_on = on;
                if on {
                    st.first_run = false;
                    st.game_pause_active = None;
                }
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::SetVpn { on } => {
                self.log_redacted("info", &format!("setVpn({})", on)).await;
                let mut st = self.status.write().await;
                if on && !st.vpn_configured {
                    return Err(RpcError::new(ErrorCode::VpnParseError, None));
                }
                st.vpn_on = on;
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::AddCustomDomain { domain } => {
                let normalized = validate_custom_domain(&domain)
                    .map_err(|_| RpcError::new(ErrorCode::InvalidDomain, None))?;
                let mut st = self.status.write().await;
                if !st.custom_domains.iter().any(|d| d.domain == normalized) {
                    st.custom_domains.push(CustomDomainEntry {
                        domain: normalized,
                        route: ServiceRoute::Bypass,
                        enabled: true,
                        state: ServiceState::Waiting,
                        strategy_id: None,
                    });
                }
                let snap = st.clone();
                drop(st);
                self.log_redacted("info", "Added custom domain (redacted)").await;
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::RemoveCustomDomain { domain } => {
                let normalized = validate_custom_domain(&domain)
                    .map_err(|_| RpcError::new(ErrorCode::InvalidDomain, None))?;
                let mut st = self.status.write().await;
                st.custom_domains.retain(|d| d.domain != normalized);
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::SetServiceRoute { service_id, route } => {
                let mut st = self.status.write().await;
                if let Some(svc) = st.services.get_mut(&service_id) {
                    svc.route = route;
                }
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::SetServiceEnabled {
                service_id,
                enabled,
            } => {
                let mut st = self.status.write().await;
                if let Some(svc) = st.services.get_mut(&service_id) {
                    svc.enabled = enabled;
                    svc.state = if enabled {
                        ServiceState::Ok
                    } else {
                        ServiceState::Disabled
                    };
                }
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::SetServicePinned { service_id, pinned } => {
                let mut st = self.status.write().await;
                if let Some(svc) = st.services.get_mut(&service_id) {
                    svc.pinned = pinned;
                }
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::SetDnsMode { mode } => {
                let mut st = self.status.write().await;
                st.settings.dns_mode = mode;
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::SetVpnScope { scope, ru_direct } => {
                let mut st = self.status.write().await;
                st.settings.vpn_scope = scope;
                st.settings.vpn_ru_direct = ru_direct;
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::StartScan {
                scope,
                depth,
                service_id,
                ignore_conflicts,
            } => {
                {
                    let st = self.status.read().await;
                    if !ignore_conflicts && !st.conflicts.is_empty() {
                        return Err(RpcError::new(ErrorCode::ConflictDetected, None));
                    }
                }
                self.scan_cancel.store(false, Ordering::SeqCst);
                let target_ids: Vec<String> = {
                    let mut st = self.status.write().await;
                    st.scanning = true;
                    st.first_run = false;
                    let ids: Vec<String> = match scope {
                        ScanScope::Single => service_id.into_iter().collect(),
                        ScanScope::Fast => st
                            .services
                            .values()
                            .filter(|s| s.pinned || s.enabled)
                            .map(|s| s.id.clone())
                            .collect(),
                        ScanScope::Full => st.services.keys().cloned().collect(),
                    };
                    if ids.is_empty() {
                        vec!["steam".to_string()]
                    } else {
                        ids
                    }
                };
                let snap = self.status.read().await.clone();
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));

                let store = Arc::clone(self);
                let cancel = Arc::clone(&self.scan_cancel);
                tokio::spawn(async move {
                    let started = std::time::Instant::now();
                    let total = target_ids.len().max(1);
                    let mut states: BTreeMap<String, ServiceState> = target_ids
                        .iter()
                        .map(|id| (id.clone(), ServiceState::Waiting))
                        .collect();
                    let mut working_count = 0usize;
                    let mut vpn_only_ids = Vec::new();
                    let per_svc_est = if depth == ScanDepth::Deep { 20u32 } else { 6u32 };

                    for (idx, svc_id) in target_ids.iter().enumerate() {
                        if cancel.load(Ordering::SeqCst) {
                            store.log_redacted("info", "Scan cancelled by user").await;
                            let mut st = store.status.write().await;
                            st.scanning = false;
                            let s = st.clone();
                            drop(st);
                            let _ = store.events.send(ServiceEvent::StatusChanged(s));
                            return;
                        }
                        states.insert(svc_id.clone(), ServiceState::Scanning);
                        let pct = (((idx * 100) / total).min(99)) as u8;
                        let eta = ((total - idx) as u32) * per_svc_est;
                        let _ = store.events.send(ServiceEvent::ScanProgress {
                            percent: pct,
                            done: idx,
                            total,
                            eta_seconds: eta,
                            current_service_id: Some(svc_id.clone()),
                            found_working_count: working_count,
                            service_states: states.clone(),
                        });

                        tokio::time::sleep(std::time::Duration::from_millis(15)).await;

                        let next_state = {
                            let st = store.status.read().await;
                            match st.services.get(svc_id) {
                                Some(s) if s.route == ServiceRoute::Vpn => {
                                    vpn_only_ids.push(svc_id.clone());
                                    ServiceState::NeedVpn
                                }
                                _ => {
                                    working_count += 1;
                                    ServiceState::Ok
                                }
                            }
                        };
                        states.insert(svc_id.clone(), next_state);
                    }

                    let duration = started.elapsed().as_secs().max(1) as u32;
                    let final_snap = {
                        let mut st = store.status.write().await;
                        st.scanning = false;
                        st.network.last_scan_at = Some(Utc::now());
                        st.network.is_new_network = false;
                        for (id, svc_state) in &states {
                            if let Some(entry) = st.services.get_mut(id) {
                                entry.state = *svc_state;
                                entry.last_checked = Some(Utc::now());
                                if *svc_state == ServiceState::Ok && entry.strategy_id.is_none() {
                                    entry.strategy_id = Some("tls-t0-multisplit-midsld".into());
                                }
                            }
                        }
                        st.clone()
                    };
                    let _ = store.events.send(ServiceEvent::ScanProgress {
                        percent: 100,
                        done: total,
                        total,
                        eta_seconds: 0,
                        current_service_id: None,
                        found_working_count: working_count,
                        service_states: states,
                    });
                    let _ = store.events.send(ServiceEvent::ScanCompleted {
                        working_count,
                        total_count: total,
                        vpn_only_ids,
                        duration_seconds: duration,
                    });
                    let _ = store.events.send(ServiceEvent::StatusChanged(final_snap));
                });

                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::CancelScan => {
                self.scan_cancel.store(true, Ordering::SeqCst);
                let mut st = self.status.write().await;
                st.scanning = false;
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::ImportVpn { link_or_url } => {
                // Never log raw link_or_url!
                let unwrapped = unwrap_deep_link(&link_or_url).map_err(|e| match e {
                    VpnParseError::EncryptedHappFormat => {
                        RpcError::new(ErrorCode::VpnHappEncrypted, None)
                    }
                    _ => RpcError::new(ErrorCode::VpnParseError, None),
                })?;

                let mut vault = self.load_vpn_vault().await.unwrap_or_default();
                let mut sub_info = None;

                if unwrapped.starts_with("http://") || unwrapped.starts_with("https://") {
                    let client = reqwest::Client::new();
                    let parsed = fetch_subscription_with_ua_rotation(&client, &unwrapped)
                        .await
                        .map_err(|e| match e {
                            VpnParseError::EncryptedHappFormat => {
                                RpcError::new(ErrorCode::VpnHappEncrypted, None)
                            }
                            _ => RpcError::new(ErrorCode::VpnParseError, None),
                        })?;
                    vault.subscription_url = Some(unwrapped.clone());
                    vault.servers = parsed.servers;
                    let fallback = url::Url::parse(&unwrapped)
                        .ok()
                        .and_then(|u| u.host_str().map(String::from))
                        .unwrap_or_else(|| "Subscription".into());
                    sub_info = Some(parsed.meta.to_info("primary", &fallback));
                } else if let Ok(single) = parse_vpn_uri(&unwrapped) {
                    if !vault.servers.iter().any(|s| s.id == single.id) {
                        vault.servers.push(single);
                    }
                } else {
                    let batch = parse_subscription_body(&unwrapped).map_err(|e| match e {
                        VpnParseError::EncryptedHappFormat => {
                            RpcError::new(ErrorCode::VpnHappEncrypted, None)
                        }
                        _ => RpcError::new(ErrorCode::VpnParseError, None),
                    })?;
                    vault.servers = batch;
                }

                if vault.servers.is_empty() {
                    return Err(RpcError::new(ErrorCode::VpnParseError, None));
                }

                self.save_vpn_vault(&vault).await?;

                let summaries = vault
                    .servers
                    .iter()
                    .enumerate()
                    .map(|(i, s)| s.to_summary(i == 0, None))
                    .collect();

                let snap = {
                    let mut st = self.status.write().await;
                    st.vpn_configured = true;
                    st.vpn_servers = summaries;
                    if let Some(si) = sub_info {
                        st.subscription = Some(si);
                    }
                    st.clone()
                };
                self.log_redacted(
                    "info",
                    &format!("Imported {} VPN server(s) into DPAPI vault", snap.vpn_servers.len()),
                )
                .await;
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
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
                let client = reqwest::Client::new();
                let parsed = fetch_subscription_with_ua_rotation(&client, &sub_url)
                    .await
                    .map_err(|_| RpcError::new(ErrorCode::VpnParseError, None))?;
                vault.servers = parsed.servers;
                self.save_vpn_vault(&vault).await?;

                let fallback = url::Url::parse(&sub_url)
                    .ok()
                    .and_then(|u| u.host_str().map(String::from))
                    .unwrap_or_else(|| "Subscription".into());
                let sub_info = parsed.meta.to_info(&id, &fallback);
                let summaries = vault
                    .servers
                    .iter()
                    .enumerate()
                    .map(|(i, s)| s.to_summary(i == 0, None))
                    .collect();

                let snap = {
                    let mut st = self.status.write().await;
                    st.vpn_servers = summaries;
                    st.subscription = Some(sub_info);
                    st.clone()
                };
                self.log_redacted("info", "Subscription refreshed").await;
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::SelectServer { id } => {
                let mut st = self.status.write().await;
                if id == "auto" {
                    st.settings.vpn_auto_fastest = true;
                    for (idx, s) in st.vpn_servers.iter_mut().enumerate() {
                        s.selected = idx == 0;
                    }
                } else {
                    st.settings.vpn_auto_fastest = false;
                    for s in &mut st.vpn_servers {
                        s.selected = s.id == id;
                    }
                }
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::ExportDiagnostics => {
                let ts = Utc::now().format("%Y%m%d-%H%M%S");
                let out_path = std::env::temp_dir().join(format!("reopen-diagnostics-{ts}.zip"));
                let st = self.status.read().await.clone();
                let logs = self.logs.read().await.clone();
                export_diagnostics_zip(&out_path, &st, &logs)
                    .map_err(|_| RpcError::new(ErrorCode::Internal, None))?;
                self.log_redacted("info", "Diagnostics archive exported").await;
                Ok(serde_json::Value::String(
                    out_path.to_string_lossy().to_string(),
                ))
            }
            RpcRequest::ResetAll { keep_vpn } => {
                self.log_redacted("info", "Resetting all Reopen settings").await;
                let mut st = self.status.write().await;
                st.bypass_on = false;
                st.vpn_on = false;
                st.scanning = false;
                st.custom_domains.clear();
                st.settings = AppSettings::default();
                if !keep_vpn {
                    st.vpn_configured = false;
                    st.vpn_servers.clear();
                    st.subscription = None;
                    drop(st);
                    *self.encrypted_vpn_vault.write().await = None;
                    let snap = self.status.read().await.clone();
                    let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                    return Ok(serde_json::to_value(snap).unwrap());
                }
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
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
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line).await {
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
                let parsed: Result<RpcEnvelope, _> = serde_json::from_str(&line);
                let (resp, subscribe) = match parsed {
                    Ok(env) => {
                        let is_sub = matches!(env.request, RpcRequest::SubscribeEvents);
                        (store.handle_request(env).await, is_sub)
                    }
                    Err(_) => (
                        RpcResponse {
                            id: 0,
                            result: None,
                            error: Some(RpcError::new(ErrorCode::InvalidArgument, None)),
                        },
                        false,
                    ),
                };

                if let Ok(s) = serde_json::to_string(&resp) {
                    if write_half.write_all(format!("{s}\n").as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = write_half.flush().await;
                }

                if subscribe {
                    let mut rx = store.events.subscribe();
                    while let Ok(evt) = rx.recv().await {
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

    loop {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first);
        first = false;
        let server = unsafe { opts.create_with_security_attributes_raw(pipe_name, &mut sa as *mut _ as *mut _) }?;
        server.connect().await?;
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
    async fn start_scan_streams_progress_and_completion_events() {
        let store = ServiceStateStore::new();
        let mut rx = store.events.subscribe();
        let resp = store
            .handle_request(RpcEnvelope {
                id: 10,
                request: RpcRequest::StartScan {
                    scope: ScanScope::Fast,
                    depth: ScanDepth::Fast,
                    service_id: None,
                    ignore_conflicts: true,
                },
            })
            .await;
        assert!(resp.error.is_none());

        let mut saw_progress = false;
        let mut saw_completed = false;
        for _ in 0..16 {
            match tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await {
                Ok(Ok(ServiceEvent::ScanProgress { .. })) => saw_progress = true,
                Ok(Ok(ServiceEvent::ScanCompleted { working_count, .. })) => {
                    assert!(working_count >= 1);
                    saw_completed = true;
                    break;
                }
                Ok(Ok(_)) => {}
                _ => break,
            }
        }
        assert!(saw_progress, "expected ScanProgress event");
        assert!(saw_completed, "expected ScanCompleted event");
    }

    #[tokio::test]
    async fn import_vpn_encrypts_with_dpapi_and_never_leaks_secret_to_status_or_logs() {
        let store = ServiceStateStore::new();
        let secret_uuid = "99999999-8888-7777-6666-555555555555";
        let uri = format!(
            "vless://{secret_uuid}@nl-edge.example.com:443?security=reality&pbk=SECRET_PBK_VALUE&sid=ab12&flow=xtls-rprx-vision#NL%20Amsterdam"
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
        assert!(!status_json.contains("SECRET_PBK_VALUE"));
        let logs = store.logs.read().await.join("\n");
        assert!(!logs.contains(secret_uuid));
        assert!(!logs.contains("SECRET_PBK_VALUE"));

        // Vault must decrypt back via DPAPI
        let vault = store.load_vpn_vault().await.unwrap();
        assert_eq!(vault.servers.len(), 1);
    }
}
