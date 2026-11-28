pub mod acl;
pub mod dpapi;
pub mod pipe_server;
pub mod supervisor;

use reopen_ipc::PIPE_NAME;
use std::path::Path;
use tracing::info;

fn load_owner_sid() -> Option<String> {
    let path = Path::new(r"C:\ProgramData\Reopen\owner.sid");
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(windows)]
mod win_svc {
    use super::*;
    use std::ffi::OsString;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    const SERVICE_NAME: &str = "ReopenService";

    define_windows_service!(ffi_service_main, service_main);

    pub fn start_dispatcher() -> Result<(), windows_service::Error> {
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
    }

    fn service_main(_arguments: Vec<OsString>) {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let stop_tx = std::sync::Mutex::new(Some(stop_tx));

        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    if let Ok(mut guard) = stop_tx.lock() {
                        if let Some(tx) = guard.take() {
                            let _ = tx.send(());
                        }
                    }
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = match service_control_handler::register(SERVICE_NAME, event_handler) {
            Ok(h) => h,
            Err(_) => return,
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let store = pipe_server::ServiceStateStore::new();
        let owner_sid = load_owner_sid();

        rt.block_on(async move {
            let watcher_store = std::sync::Arc::clone(&store);
            tokio::spawn(async move {
                supervisor::run_background_watchers(watcher_store).await;
            });
            tokio::select! {
                _ = pipe_server::run_named_pipe_server(PIPE_NAME, owner_sid.as_deref(), store) => {},
                _ = stop_rx => {
                    info!("ReopenService stop requested — shutting down cleanly");
                }
            }
        });

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let console_mode = std::env::args().any(|a| a == "--console");
    if console_mode {
        info!("Running ReopenService in foreground --console mode");
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let store = pipe_server::ServiceStateStore::new();
        let owner_sid = load_owner_sid();
        #[cfg(windows)]
        rt.block_on(async move {
            if let Err(e) =
                pipe_server::run_named_pipe_server(PIPE_NAME, owner_sid.as_deref(), store).await
            {
                tracing::error!("Pipe server exited: {e}");
            }
        });
        return;
    }

    #[cfg(windows)]
    {
        if let Err(e) = win_svc::start_dispatcher() {
            tracing::error!("Not running under SCM (use --console for local dev): {e}");
        }
    }
}
