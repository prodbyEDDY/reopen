use reopen_ipc::{
    AppSettings, DnsMode, RpcEnvelope, RpcRequest, RpcResponse, ScanDepth, ScanScope,
    ServiceEvent, ServiceRoute, SystemStatus, VpnScope, PIPE_NAME,
};
use std::sync::atomic::{AtomicU64, Ordering};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, WindowEvent,
};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

static NEXT_RPC_ID: AtomicU64 = AtomicU64::new(1);

async fn send_pipe_rpc(request: RpcRequest) -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;

        let id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
        let env = RpcEnvelope { id, request };
        let mut payload = serde_json::to_string(&env).map_err(|e| e.to_string())?;
        payload.push('\n');

        let client = ClientOptions::new()
            .open(PIPE_NAME)
            .map_err(|_| "SERVICE_UNAVAILABLE".to_string())?;
        let (read_half, mut write_half) = tokio::io::split(client);
        write_half
            .write_all(payload.as_bytes())
            .await
            .map_err(|_| "SERVICE_UNAVAILABLE".to_string())?;
        write_half
            .flush()
            .await
            .map_err(|_| "SERVICE_UNAVAILABLE".to_string())?;

        let mut reader = BufReader::new(read_half);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|_| "SERVICE_UNAVAILABLE".to_string())?;

        let resp: RpcResponse =
            serde_json::from_str(&line).map_err(|e| format!("IPC_DECODE: {e}"))?;
        if let Some(err) = resp.error {
            return Err(serde_json::to_string(&err).unwrap_or_else(|_| "UNKNOWN".into()));
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }
    #[cfg(not(windows))]
    {
        let _ = request;
        Err("SERVICE_UNAVAILABLE".to_string())
    }
}

#[tauri::command]
async fn ipc_get_status() -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::GetStatus).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_set_bypass(on: bool) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::SetBypass { on }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_set_vpn(on: bool) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::SetVpn { on }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_start_scan(
    scope: ScanScope,
    depth: ScanDepth,
    service_id: Option<String>,
    ignore_conflicts: bool,
) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::StartScan {
        scope,
        depth,
        service_id,
        ignore_conflicts,
    })
    .await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_cancel_scan() -> Result<(), String> {
    let _ = send_pipe_rpc(RpcRequest::CancelScan).await?;
    Ok(())
}

#[tauri::command]
async fn ipc_set_service_route(
    service_id: String,
    route: ServiceRoute,
) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::SetServiceRoute { service_id, route }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_set_service_enabled(
    service_id: String,
    enabled: bool,
) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::SetServiceEnabled {
        service_id,
        enabled,
    })
    .await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_set_service_pinned(service_id: String, pinned: bool) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::SetServicePinned { service_id, pinned }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_add_custom_domain(domain: String) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::AddCustomDomain { domain }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_remove_custom_domain(domain: String) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::RemoveCustomDomain { domain }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_set_dns_mode(mode: DnsMode) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::SetDnsMode { mode }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_import_vpn(link_or_url: String) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::ImportVpn { link_or_url }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_refresh_subscription(id: String) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::RefreshSubscription { id }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_select_server(id: String) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::SelectServer { id }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_set_vpn_scope(scope: VpnScope, ru_direct: bool) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::SetVpnScope { scope, ru_direct }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_set_settings(settings: AppSettings) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::SetSettings { settings }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn ipc_export_diagnostics() -> Result<String, String> {
    let val = send_pipe_rpc(RpcRequest::ExportDiagnostics).await?;
    val.as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| "INVALID_RESPONSE".to_string())
}

#[tauri::command]
async fn ipc_reset_all(keep_vpn: bool) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(RpcRequest::ResetAll { keep_vpn }).await?;
    serde_json::from_value(val).map_err(|e| e.to_string())
}

#[tauri::command]
async fn show_main_window(app: AppHandle, tab: Option<String>) -> Result<(), String> {
    if let Some(tray) = app.get_webview_window("tray") {
        let _ = tray.hide();
    }
    if let Some(main) = app.get_webview_window("main") {
        let _ = main.show();
        let _ = main.unminimize();
        let _ = main.set_focus();
        if let Some(t) = tab {
            let _ = main.emit("reopen:navigate", t);
        }
    }
    Ok(())
}

#[tauri::command]
async fn repair_service_elevated() -> Result<(), String> {
    // Only invokes user-approved elevated service repair when the user explicitly clicks "Repair".
    Err("USE_ADMIN_SCRIPT".to_string())
}

fn toggle_tray_popup(app: &AppHandle) {
    if let Some(tray_win) = app.get_webview_window("tray") {
        let visible = tray_win.is_visible().unwrap_or(false);
        if visible {
            let _ = tray_win.hide();
        } else {
            let _ = tray_win.show();
            let _ = tray_win.set_focus();
        }
    }
}

async fn run_event_subscription_loop(app: AppHandle) {
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        let mut backoff_ms = 500u64;
        loop {
            match ClientOptions::new().open(PIPE_NAME) {
                Ok(client) => {
                    backoff_ms = 500;
                    let (read_half, mut write_half) = tokio::io::split(client);
                    let id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
                    let env = RpcEnvelope {
                        id,
                        request: RpcRequest::SubscribeEvents,
                    };
                    if let Ok(mut payload) = serde_json::to_string(&env) {
                        payload.push('\n');
                        if write_half.write_all(payload.as_bytes()).await.is_ok()
                            && write_half.flush().await.is_ok()
                        {
                            let mut reader = BufReader::new(read_half);
                            let mut line = String::new();
                            // First line is RpcResponse ack for SubscribeEvents
                            if reader.read_line(&mut line).await.is_ok() {
                                loop {
                                    line.clear();
                                    match reader.read_line(&mut line).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(_) => {
                                            if let Ok(evt) =
                                                serde_json::from_str::<ServiceEvent>(&line)
                                            {
                                                if let ServiceEvent::StatusChanged(ref st) = evt {
                                                    if let Some(tray) =
                                                        app.tray_by_id("reopen-tray")
                                                    {
                                                        let tip = if st.bypass_on && st.vpn_on {
                                                            "Reopen — Bypass + VPN"
                                                        } else if st.bypass_on {
                                                            "Reopen — Active"
                                                        } else if st.vpn_on {
                                                            "Reopen — VPN"
                                                        } else {
                                                            "Reopen"
                                                        };
                                                        let _ = tray.set_tooltip(Some(tip));
                                                    }
                                                }
                                                let _ = app.emit("reopen:service-event", evt);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Err(_) => {
                    backoff_ms = (backoff_ms * 2).min(5_000);
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = app;
    }
}

pub fn run() {
    let start_in_tray = std::env::args().any(|a| a == "--tray");

    tauri::Builder::default()
        .setup(move |app| {
            if start_in_tray {
                if let Some(main) = app.get_webview_window("main") {
                    let _ = main.hide();
                }
            }

            let open_item = MenuItem::with_id(app, "open", "Open Reopen", true, None::<&str>)?;
            let toggle_bypass =
                MenuItem::with_id(app, "toggle_bypass", "Toggle Bypass", true, None::<&str>)?;
            let toggle_vpn = MenuItem::with_id(app, "toggle_vpn", "Toggle VPN", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &toggle_bypass, &toggle_vpn, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::with_id("reopen-tray")
                .menu(&menu)
                .tooltip("Reopen")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(main) = app.get_webview_window("main") {
                            let _ = main.show();
                            let _ = main.unminimize();
                            let _ = main.set_focus();
                        }
                    }
                    "toggle_bypass" => {
                        let _ = app.emit("reopen:tray-toggle-bypass", ());
                    }
                    "toggle_vpn" => {
                        let _ = app.emit("reopen:tray-toggle-vpn", ());
                    }
                    "quit" => {
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_tray_popup(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let _ = tray_builder.build(app)?;

            // Subscribe to ReopenService event stream over named pipe (Section 3.4: zero UI polling)
            let event_app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                run_event_subscription_loop(event_app).await;
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    // Minimize to tray instead of quitting (Section 8.1)
                    api.prevent_close();
                    let _ = window.hide();
                }
            } else if window.label() == "tray" {
                if let WindowEvent::Focused(false) = event {
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            ipc_get_status,
            ipc_set_bypass,
            ipc_set_vpn,
            ipc_start_scan,
            ipc_cancel_scan,
            ipc_set_service_route,
            ipc_set_service_enabled,
            ipc_set_service_pinned,
            ipc_add_custom_domain,
            ipc_remove_custom_domain,
            ipc_set_dns_mode,
            ipc_import_vpn,
            ipc_refresh_subscription,
            ipc_select_server,
            ipc_set_vpn_scope,
            ipc_set_settings,
            ipc_export_diagnostics,
            ipc_reset_all,
            show_main_window,
            repair_service_elevated
        ])
        .run(tauri::generate_context!())
        .expect("error while running Reopen desktop application");
}
