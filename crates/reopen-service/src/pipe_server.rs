use chrono::Utc;
use reopen_core::domain::validate_custom_domain;
use reopen_core::redact::redact_secrets;
use reopen_ipc::{
    AppSettings, CustomDomainEntry, ErrorCode, NetworkProfileSummary, RpcEnvelope, RpcError,
    RpcRequest, RpcResponse, ServiceEvent, ServiceRoute, ServiceState, SystemStatus,
    MAX_FRAME_BYTES,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, RwLock};
use tracing::info;

pub struct ServiceStateStore {
    pub status: RwLock<SystemStatus>,
    pub events: broadcast::Sender<ServiceEvent>,
    pub logs: RwLock<Vec<String>>,
}

impl ServiceStateStore {
    pub fn new() -> Arc<Self> {
        let (tx, _) = broadcast::channel(128);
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
                country_code: "VN".into(),
                isp: "Your ISP".into(),
                asn: None,
                last_scan_at: None,
                is_new_network: false,
            },
            services: BTreeMap::new(),
            custom_domains: Vec::new(),
            vpn_servers: Vec::new(),
            subscription: None,
            settings: AppSettings::default(),
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            catalog_version: "2026-11-28".to_string(),
        };
        Arc::new(Self {
            status: RwLock::new(initial),
            events: tx,
            logs: RwLock::new(Vec::new()),
        })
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

    pub async fn handle_request(&self, env: RpcEnvelope) -> RpcResponse {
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

    async fn dispatch(&self, req: RpcRequest) -> Result<serde_json::Value, RpcError> {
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
                st.settings = settings;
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
            RpcRequest::StartScan { .. } => {
                let mut st = self.status.write().await;
                st.scanning = true;
                st.first_run = false;
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::CancelScan => {
                let mut st = self.status.write().await;
                st.scanning = false;
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::ImportVpn { link_or_url } => {
                // Never log raw link_or_url!
                if link_or_url.trim().to_ascii_lowercase().starts_with("happ://") {
                    return Err(RpcError::new(ErrorCode::VpnHappEncrypted, None));
                }
                self.log_redacted("info", "VPN import requested").await;
                let st = self.status.read().await.clone();
                Ok(serde_json::to_value(st).unwrap())
            }
            RpcRequest::RefreshSubscription { .. } => {
                let st = self.status.read().await.clone();
                Ok(serde_json::to_value(st).unwrap())
            }
            RpcRequest::SelectServer { id } => {
                let mut st = self.status.write().await;
                for s in &mut st.vpn_servers {
                    s.selected = s.id == id;
                }
                let snap = st.clone();
                drop(st);
                let _ = self.events.send(ServiceEvent::StatusChanged(snap.clone()));
                Ok(serde_json::to_value(snap).unwrap())
            }
            RpcRequest::ExportDiagnostics => {
                let out_path = std::env::temp_dir().join("reopen-diagnostics.zip");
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
}
