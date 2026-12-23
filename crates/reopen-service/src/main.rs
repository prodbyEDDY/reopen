pub mod acl;
pub mod adapters;
pub mod dnsprobe;
pub mod dpapi;
pub mod engine;
pub mod logfile;
pub mod netcfg;
pub mod paths;
pub mod pipe_server;
pub mod procs;
pub mod safe_dns;
#[cfg(windows)]
pub mod setup;
pub mod state;
pub mod supervisor;
pub mod webprobe;

use reopen_ipc::PIPE_NAME;
use std::sync::Arc;
use tracing::info;

/// User whose app may talk to the service. Without a valid one the pipe is open to
/// SYSTEM/Administrators only and the app (a standard, non-elevated user) gets "access denied";
/// the service itself must keep working, so this is logged and not an error.
fn load_owner_sid(paths: &paths::Paths) -> Option<String> {
    let sid = std::fs::read_to_string(paths.owner_sid_file())
        .map_err(|e| e.to_string())
        .and_then(|s| acl::validate_owner_sid(&s).map_err(|e| e.to_string()));
    match sid {
        Ok(sid) => Some(sid),
        Err(e) => {
            tracing::warn!("owner.sid unusable ({e}); the app will not be able to connect — run Repair");
            None
        }
    }
}

/// Shared service body for SCM and `--console` modes: start engine, watchers and pipe server,
/// and on stop bring the system back (kill children, restore DNS). An error means the service
/// stopped by itself and has to be started again.
async fn run_service(stop: impl std::future::Future<Output = ()>) -> Result<(), String> {
    let paths = paths::Paths::detect();
    let owner_sid = load_owner_sid(&paths);
    info!(
        "ReopenService starting (install_dir={}, data_dir={})",
        paths.install_dir.display(),
        paths.data_dir.display()
    );
    let store = pipe_server::ServiceStateStore::open(paths);
    let engine = Arc::clone(&store.engine);
    // Startup (DNS recovery, network detection, restoring bypass/VPN) runs alongside the pipe
    // so a stop request from SCM is honoured immediately, not after startup finishes.
    let startup = {
        let (e, s) = (Arc::clone(&engine), Arc::clone(&store));
        tokio::spawn(async move { e.startup(&s).await })
    };

    let mut watchers = tokio::spawn(supervisor::run_background_watchers(Arc::clone(&store)));
    let pipe_store = Arc::clone(&store);
    let outcome = tokio::select! {
        res = pipe_server::run_named_pipe_server(PIPE_NAME, owner_sid.as_deref(), pipe_store) => {
            Err(format!("pipe server exited: {res:?}"))
        },
        res = &mut watchers => Err(format!("background checks exited: {res:?}")),
        _ = stop => {
            info!("ReopenService stop requested — shutting down cleanly");
            Ok(())
        }
    };
    if let Err(e) = &outcome {
        tracing::error!("{e}");
    }
    store.scan_cancel.press();
    engine.check_stop.press();
    startup.abort();
    watchers.abort();
    engine.shutdown().await;
    info!("ReopenService stopped; DNS restored and child processes terminated");
    outcome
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

        let stop_handle = status_handle;
        let outcome = rt.block_on(run_service(async move {
            let _ = stop_rx.await;
            // Tell SCM we are stopping: restoring DNS and killing children can take a few seconds.
            let _ = stop_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::StopPending,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 1,
                wait_hint: Duration::from_secs(20),
                process_id: None,
            });
        }));

        // With an error code Windows starts the service again (failure actions in setup.rs).
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: match outcome {
                Ok(()) => ServiceExitCode::Win32(0),
                Err(_) => ServiceExitCode::ServiceSpecific(1),
            },
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }
}

const LOG_LIMIT: u64 = 5 * 1024 * 1024;

/// In service mode logs go to `%ProgramData%\Reopen\logs\service.log` (messages are already
/// redacted by `log_redacted`).
fn init_logging(to_file: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if to_file {
        let dir = paths::Paths::detect().logs_dir();
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(file) = logfile::LogFile::open(dir.join("service.log"), LOG_LIMIT) {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(std::sync::Mutex::new(file))
                .init();
            return;
        }
    }
    // The installer shows this output in its window, colour codes would be garbage there.
    let colours = std::io::IsTerminal::is_terminal(&std::io::stdout());
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(colours)
        .init();
}

fn main() {
    // One process-wide TLS provider (aws-lc, with post-quantum key exchange available).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args: Vec<String> = std::env::args().collect();
    let cli_mode = args.iter().any(|a| {
        matches!(a.as_str(), "--console" | "--install" | "--repair" | "--uninstall" | "--stop")
    });
    init_logging(!cli_mode);
    #[cfg(windows)]
    {
        let action = if args.iter().any(|a| a == "--install" || a == "--repair") {
            Some(setup::install(setup::owner_sid_arg(&args)))
        } else if args.iter().any(|a| a == "--uninstall") {
            Some(setup::uninstall(args.iter().any(|a| a == "--purge")))
        } else if args.iter().any(|a| a == "--stop") {
            Some(setup::stop())
        } else {
            None
        };
        if let Some(res) = action {
            match res {
                Ok(()) => {
                    info!("done");
                    std::process::exit(0);
                }
                Err(e) => {
                    tracing::error!("{e}");
                    std::process::exit(1);
                }
            }
        }
    }
    let console_mode = args.iter().any(|a| a == "--console");
    #[cfg(windows)]
    if console_mode && setup::service_running() {
        tracing::error!(
            "ReopenService is installed and running; stop it first (it owns DNS and the bypass)."
        );
        std::process::exit(2);
    }
    if console_mode {
        info!("Running ReopenService in foreground --console mode");
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        let outcome = rt.block_on(run_service(async {
            let _ = tokio::signal::ctrl_c().await;
        }));
        std::process::exit(i32::from(outcome.is_err()));
    }

    #[cfg(windows)]
    {
        if let Err(e) = win_svc::start_dispatcher() {
            tracing::error!("Not running under SCM (use --console for local dev): {e}");
        }
    }
}
