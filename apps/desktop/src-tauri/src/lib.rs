use base64::Engine as _;
use reopen_ipc::{
    AppSettings, DnsMode, RpcEnvelope, RpcRequest, RpcResponse, ScanDepth, ScanScope,
    ServiceEvent, ServiceRoute, SystemStatus, VpnScope, PIPE_NAME,
};
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State, WindowEvent, Wry,
};
use tauri_plugin_deep_link::DeepLinkExt;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

mod updates;

static NEXT_RPC_ID: AtomicU64 = AtomicU64::new(1);

/// Rejection used when the named pipe cannot be reached (service stopped / not installed).
const SERVICE_UNAVAILABLE: &str = "SERVICE_UNAVAILABLE";
/// Upper bound for one RPC round-trip (subscription import tries several User-Agents).
const RPC_TIMEOUT: Duration = Duration::from_secs(180);
/// Env switch that lets *debug* builds touch the user's registry (autostart, `reopen://`).
const DEV_REGISTRY_ENV: &str = "REOPEN_DEV_REGISTRY";
const TRAY_ID: &str = "reopen-tray";

fn rpc_error(code: &str) -> String {
    format!("{{\"code\":\"{code}\"}}")
}

fn internal_err() -> String {
    rpc_error("internal")
}

/// Debug builds run from `target\debug`; never register that path in the user's registry
/// unless the developer explicitly asks for it.
fn registry_writes_allowed() -> bool {
    !cfg!(debug_assertions) || std::env::var_os(DEV_REGISTRY_ENV).is_some()
}

// ---------------------------------------------------------------------------------- pipe

/// The process behind the Reopen named pipe must be the registered ReopenService.
/// A normal user may not open a LocalSystem process to read its path, but may query the
/// service's PID from the Service Control Manager — so compare the pipe server's PID with it.
/// (Only an administrator can register/alter the service, so the PID proves the identity.)
/// Debug builds also accept a server when the service isn't running (`scripts/dev-run-service.cmd`).
#[cfg(windows)]
fn pipe_server_is_ours(client: &tokio::net::windows::named_pipe::NamedPipeClient) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    let mut pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle() as _, &mut pid) } == 0 {
        return false;
    }
    match reopen_service_pid() {
        Some(service_pid) if service_pid != 0 => service_pid == pid,
        _ => cfg!(debug_assertions),
    }
}

/// PID of the running ReopenService from the SCM (`None` if not installed / not running).
#[cfg(windows)]
fn reopen_service_pid() -> Option<u32> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };
    let name: Vec<u16> = "ReopenService".encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return None;
        }
        let mut status: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut needed = 0u32;
        let ok = QueryServiceStatusEx(
            svc,
            SC_STATUS_PROCESS_INFO,
            &mut status as *mut _ as *mut u8,
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        ) != 0;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        (ok && status.dwCurrentState == SERVICE_RUNNING).then_some(status.dwProcessId)
    }
}

#[cfg(windows)]
async fn connect_pipe() -> Result<tokio::net::windows::named_pipe::NamedPipeClient, String> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;
    // All pipe instances can be momentarily busy while the service spins up the next one;
    // that is not an outage, so retry briefly instead of reporting SERVICE_UNAVAILABLE.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        match ClientOptions::new().open(PIPE_NAME) {
            // Anyone can create a pipe with this name while the real service is not running
            // (e.g. during delayed start): never send VPN links to an impostor.
            Ok(client) if pipe_server_is_ours(&client) => return Ok(client),
            Ok(_) => {
                tracing::warn!("pipe server is not ReopenService; refusing to talk to it");
                return Err(SERVICE_UNAVAILABLE.to_string());
            }
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY)
                    && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(_) => return Err(SERVICE_UNAVAILABLE.to_string()),
        }
    }
}

async fn send_pipe_rpc(request: RpcRequest) -> Result<serde_json::Value, String> {
    #[cfg(windows)]
    {
        let id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
        let env = RpcEnvelope { id, request };
        let mut payload = serde_json::to_string(&env).map_err(|_| internal_err())?;
        payload.push('\n');

        let exchange = async {
            let client = connect_pipe().await?;
            let (read_half, mut write_half) = tokio::io::split(client);
            write_half
                .write_all(payload.as_bytes())
                .await
                .map_err(|_| SERVICE_UNAVAILABLE.to_string())?;
            write_half
                .flush()
                .await
                .map_err(|_| SERVICE_UNAVAILABLE.to_string())?;
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .await
                .map_err(|_| SERVICE_UNAVAILABLE.to_string())?;
            if n == 0 {
                return Err(SERVICE_UNAVAILABLE.to_string());
            }
            Ok::<String, String>(line)
        };
        let line = tokio::time::timeout(RPC_TIMEOUT, exchange)
            .await
            .map_err(|_| internal_err())??;

        let resp: RpcResponse = serde_json::from_str(&line).map_err(|_| internal_err())?;
        if let Some(err) = resp.error {
            // `{"code":"conflict_detected"}` etc. — the UI maps codes to localized text.
            return Err(serde_json::to_string(&err).unwrap_or_else(|_| internal_err()));
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }
    #[cfg(not(windows))]
    {
        let _ = request;
        Err(SERVICE_UNAVAILABLE.to_string())
    }
}

/// Every mutating command returns the fresh `SystemStatus`; the desktop side also applies
/// the bits the SYSTEM service cannot (per-user autostart).
async fn rpc_status(request: RpcRequest) -> Result<SystemStatus, String> {
    let val = send_pipe_rpc(request).await?;
    let st: SystemStatus = serde_json::from_value(val).map_err(|_| internal_err())?;
    autostart::sync(st.settings.autostart);
    Ok(st)
}

// ---------------------------------------------------------------------------------- autostart

/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Reopen = "<exe>" --tray`.
/// The service runs as SYSTEM and cannot write the interactive user's hive, so the UI does it.
mod autostart {
    use std::sync::atomic::{AtomicU8, Ordering};

    const UNKNOWN: u8 = 0;
    const OFF: u8 = 1;
    const ON: u8 = 2;
    static LAST_APPLIED: AtomicU8 = AtomicU8::new(UNKNOWN);

    pub fn sync(enabled: bool) {
        let want = if enabled { ON } else { OFF };
        if LAST_APPLIED.swap(want, Ordering::SeqCst) == want {
            return;
        }
        if !super::registry_writes_allowed() {
            tracing::info!(
                "autostart={enabled} not applied in a debug build (set {} to allow)",
                super::DEV_REGISTRY_ENV
            );
            return;
        }
        if let Err(e) = apply(enabled) {
            tracing::warn!("failed to update autostart entry: {e}");
            LAST_APPLIED.store(UNKNOWN, Ordering::SeqCst);
        }
    }

    #[cfg(windows)]
    fn apply(enabled: bool) -> std::io::Result<()> {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
        use winreg::RegKey;
        const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
        const VALUE_NAME: &str = "Reopen";

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (run, _) = hkcu.create_subkey_with_flags(RUN_KEY, KEY_READ | KEY_WRITE)?;
        if enabled {
            let exe = std::env::current_exe()?;
            let command = format!("\"{}\" --tray", exe.display());
            let current: Option<String> = run.get_value(VALUE_NAME).ok();
            if current.as_deref() != Some(command.as_str()) {
                run.set_value(VALUE_NAME, &command)?;
            }
        } else {
            match run.delete_value(VALUE_NAME) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    fn apply(_enabled: bool) -> std::io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------------- repair

/// Rejections of `repair_service_elevated`; the Service-down screen maps them to a sentence.
const REPAIR_CANCELLED: &str = "REPAIR_CANCELLED";
const REPAIR_FAILED: &str = "REPAIR_FAILED";
const SERVICE_BINARY_MISSING: &str = "SERVICE_BINARY_MISSING";
/// Upper bound for the elevated `reopen-service.exe --repair` (create/update + start).
const REPAIR_TIMEOUT: Duration = Duration::from_secs(60);
const SERVICE_EXE: &str = "reopen-service.exe";

/// The installer puts `reopen-service.exe` next to the desktop exe. Debug builds also look in
/// the workspace's release output (`cargo build --release -p reopen-service`).
fn find_service_binary() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
    {
        candidates.push(dir.join(SERVICE_EXE));
    }
    if cfg!(debug_assertions) {
        // CARGO_MANIFEST_DIR = <workspace>/apps/desktop/src-tauri
        if let Some(workspace) = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(3) {
            candidates.push(workspace.join("target").join("release").join(SERVICE_EXE));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Starts a program through the UAC prompt (`runas`) and waits for it.
#[cfg(windows)]
mod elevate {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND,
        HWND, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    #[derive(Debug)]
    pub enum ElevateError {
        /// The user answered "No" in the UAC prompt.
        Cancelled,
        NotFound,
        /// Could not start, timed out, or the exit code could not be read.
        Failed,
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Runs `exe params` elevated (hidden window) and returns its exit code. `exe` and `params`
    /// are fixed by the caller — never built from user-controlled text. `owner` is the HWND
    /// the UAC prompt belongs to (0 = none).
    pub fn run_elevated(
        exe: &Path,
        params: &str,
        owner: isize,
        timeout: Duration,
    ) -> Result<u32, ElevateError> {
        let verb = wide(OsStr::new("runas"));
        let file = wide(exe.as_os_str());
        let parameters = wide(OsStr::new(params));
        let directory = exe.parent().map(|d| wide(d.as_os_str()));

        // SAFETY: SHELLEXECUTEINFOW is a plain C struct; all-zero is its documented default.
        let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
        info.hwnd = owner as HWND;
        info.lpVerb = verb.as_ptr();
        info.lpFile = file.as_ptr();
        info.lpParameters = parameters.as_ptr();
        info.lpDirectory = directory.as_ref().map_or(std::ptr::null(), |d| d.as_ptr());
        info.nShow = SW_HIDE;

        // SAFETY: every string pointer in `info` is a NUL-terminated buffer alive for the call.
        if unsafe { ShellExecuteExW(&mut info) } == 0 {
            // SAFETY: plain thread-local error read right after the failed call.
            return Err(match unsafe { GetLastError() } {
                ERROR_CANCELLED => ElevateError::Cancelled,
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => ElevateError::NotFound,
                _ => ElevateError::Failed,
            });
        }
        let process = info.hProcess;
        if process.is_null() {
            return Err(ElevateError::Failed);
        }
        let wait_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: `process` is the process handle ShellExecuteExW handed to us
        // (SEE_MASK_NOCLOSEPROCESS); it is closed exactly once below.
        unsafe {
            let mut code = 0u32;
            let result = if WaitForSingleObject(process, wait_ms) == WAIT_OBJECT_0
                && GetExitCodeProcess(process, &mut code) != 0
            {
                Ok(code)
            } else {
                Err(ElevateError::Failed)
            };
            CloseHandle(process);
            result
        }
    }
}

// ---------------------------------------------------------------------------------- tray icon

/// Overall state drawn as a dot on the tray icon. The UI sends the same variant its sidebar
/// shows (`getOverallStatus` in src/lib/status.ts), so tray and window always agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum TrayIndicator {
    /// Bypass (and VPN) working.
    Ok,
    /// VPN only, or bypass paused for a game.
    Vpn,
    /// Bypass/VPN error, missing files, service down, whitelist.
    Err,
    /// Off, offline, first run.
    Idle,
    /// A scan is running.
    Scan,
}

impl TrayIndicator {
    fn color(self) -> [u8; 3] {
        match self {
            Self::Ok => [0x3F, 0xB9, 0x50],
            Self::Vpn => [0xD2, 0x99, 0x22],
            Self::Err => [0xF8, 0x51, 0x49],
            Self::Idle => [0x8B, 0x94, 0x9E],
            Self::Scan => [0xE6, 0xED, 0xF3],
        }
    }
}

/// Indicator currently drawn on the tray icon (`None` = the plain startup icon).
#[derive(Default)]
struct TrayIndicatorState(Mutex<Option<TrayIndicator>>);

/// Dark ring around the dot so it reads on light and dark taskbars.
const DOT_RING: [u8; 3] = [0x0D, 0x11, 0x17];

/// Straight-alpha "source over" of `rgb` with coverage `alpha` onto one RGBA pixel.
fn blend_over(px: &mut [u8], rgb: [u8; 3], alpha: f32) {
    if alpha <= 0.0 {
        return;
    }
    let dst_a = f32::from(px[3]) / 255.0;
    let out_a = alpha + dst_a * (1.0 - alpha);
    for c in 0..3 {
        let v = (f32::from(rgb[c]) * alpha + f32::from(px[c]) * dst_a * (1.0 - alpha)) / out_a;
        px[c] = v.round().clamp(0.0, 255.0) as u8;
    }
    px[3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
}

/// Copy of an RGBA icon with a filled status dot in the bottom-right corner. Sizes are relative
/// to a 16-px tray icon: a 6-px dot with a 1-px dark ring, anti-aliased.
fn draw_status_dot(rgba: &[u8], width: u32, height: u32, color: [u8; 3]) -> Vec<u8> {
    let mut out = rgba.to_vec();
    let (w, h) = (width as usize, height as usize);
    if w == 0 || h == 0 || out.len() < w * h * 4 {
        return out;
    }
    let unit = w.min(h) as f32 / 16.0;
    let fill_r = 3.0 * unit;
    let outer_r = fill_r + unit.max(1.0);
    let (cx, cy) = (w as f32 - outer_r, h as f32 - outer_r);
    let x0 = (cx - outer_r - 1.0).floor().max(0.0) as usize;
    let y0 = (cy - outer_r - 1.0).floor().max(0.0) as usize;
    for y in y0..h {
        for x in x0..w {
            let (dx, dy) = (x as f32 + 0.5 - cx, y as f32 + 0.5 - cy);
            let d = (dx * dx + dy * dy).sqrt();
            let ring = (outer_r - d + 0.5).clamp(0.0, 1.0);
            if ring <= 0.0 {
                continue;
            }
            let fill = (fill_r - d + 0.5).clamp(0.0, 1.0);
            let i = (y * w + x) * 4;
            let px = &mut out[i..i + 4];
            blend_over(px, DOT_RING, ring);
            blend_over(px, color, fill);
        }
    }
    out
}

/// Draws `indicator` on the tray icon, only when it differs from what is shown already.
fn apply_tray_indicator(
    app: &AppHandle,
    tray: &TrayIcon<Wry>,
    shown: &TrayIndicatorState,
    indicator: TrayIndicator,
) {
    let Ok(mut current) = shown.0.lock() else {
        return;
    };
    if *current == Some(indicator) {
        return;
    }
    let Some(base) = app.default_window_icon() else {
        return;
    };
    let (w, h) = (base.width(), base.height());
    let rgba = draw_status_dot(base.rgba(), w, h, indicator.color());
    match tray.set_icon(Some(Image::new_owned(rgba, w, h))) {
        Ok(()) => *current = Some(indicator),
        Err(e) => tracing::warn!("could not update the tray icon: {e}"),
    }
}

// ---------------------------------------------------------------------------------- state

/// `reopen://…` link that arrived before (or while) the UI was ready; taken by the UI.
#[derive(Default)]
struct PendingDeepLink(Mutex<Option<String>>);

/// Diagnostics archives saved in this session — the only paths `reveal_exported_file` opens.
#[derive(Default)]
struct ExportedFiles(Mutex<Vec<PathBuf>>);

/// Tray context-menu entries, relabelled by the UI in the user's language.
struct TrayMenuItems {
    open: MenuItem<Wry>,
    toggle_bypass: MenuItem<Wry>,
    toggle_vpn: MenuItem<Wry>,
    quit: MenuItem<Wry>,
}

#[derive(Clone, Serialize)]
struct ServiceConnection {
    connected: bool,
}

// ---------------------------------------------------------------------------------- commands

#[tauri::command]
async fn ipc_get_status() -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::GetStatus).await
}

#[tauri::command]
async fn ipc_set_bypass(on: bool) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::SetBypass { on }).await
}

#[tauri::command]
async fn ipc_set_vpn(on: bool) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::SetVpn { on }).await
}

#[tauri::command]
async fn ipc_start_scan(
    scope: ScanScope,
    depth: ScanDepth,
    service_id: Option<String>,
    ignore_conflicts: bool,
) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::StartScan {
        scope,
        depth,
        service_id,
        ignore_conflicts,
    })
    .await
}

#[tauri::command]
async fn ipc_cancel_scan() -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::CancelScan).await
}

#[tauri::command]
async fn ipc_set_service_route(
    service_id: String,
    route: ServiceRoute,
) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::SetServiceRoute { service_id, route }).await
}

#[tauri::command]
async fn ipc_set_service_enabled(
    service_id: String,
    enabled: bool,
) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::SetServiceEnabled {
        service_id,
        enabled,
    })
    .await
}

#[tauri::command]
async fn ipc_set_service_pinned(service_id: String, pinned: bool) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::SetServicePinned { service_id, pinned }).await
}

#[tauri::command]
async fn ipc_add_custom_domain(domain: String) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::AddCustomDomain { domain }).await
}

#[tauri::command]
async fn ipc_remove_custom_domain(domain: String) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::RemoveCustomDomain { domain }).await
}

#[tauri::command]
async fn ipc_set_dns_mode(mode: DnsMode) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::SetDnsMode { mode }).await
}

#[tauri::command]
async fn ipc_import_vpn(link_or_url: String) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::ImportVpn { link_or_url }).await
}

#[tauri::command]
async fn ipc_refresh_subscription(id: String) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::RefreshSubscription { id }).await
}

#[tauri::command]
async fn ipc_select_server(id: String) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::SelectServer { id }).await
}

#[tauri::command]
async fn ipc_set_vpn_scope(scope: VpnScope, ru_direct: bool) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::SetVpnScope { scope, ru_direct }).await
}

#[tauri::command]
async fn ipc_set_settings(settings: AppSettings) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::SetSettings { settings }).await
}

#[tauri::command]
async fn ipc_reset_all(keep_vpn: bool) -> Result<SystemStatus, String> {
    rpc_status(RpcRequest::ResetAll { keep_vpn }).await
}

#[derive(Deserialize)]
struct DiagnosticsPayload {
    file_name: String,
    zip_base64: String,
}

/// Keeps only a plain `*.zip` file name (no directories, no odd characters).
fn sanitize_zip_name(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let cleaned: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let cleaned = cleaned.trim_start_matches('.').to_string();
    if cleaned.is_empty() {
        "reopen-diagnostics.zip".to_string()
    } else if !cleaned.to_ascii_lowercase().ends_with(".zip") {
        format!("{cleaned}.zip")
    } else {
        cleaned
    }
}

/// Writes `bytes` to `dir/name`, adding ` (1)`, ` (2)`… instead of overwriting.
fn write_unique(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, "zip"));
    for i in 0..100 {
        let candidate = if i == 0 {
            dir.join(name)
        } else {
            dir.join(format!("{stem} ({i}).{ext}"))
        };
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut f) => {
                f.write_all(bytes)?;
                f.flush()?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no free file name",
    ))
}

/// The service returns the archive itself; save it where the user will find it
/// (Downloads → Desktop → temp) and return the full path.
#[tauri::command]
async fn ipc_export_diagnostics(
    app: AppHandle,
    exports: State<'_, ExportedFiles>,
) -> Result<String, String> {
    let val = send_pipe_rpc(RpcRequest::ExportDiagnostics).await?;
    let payload: DiagnosticsPayload = serde_json::from_value(val).map_err(|_| internal_err())?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(payload.zip_base64.as_bytes())
        .map_err(|_| internal_err())?;
    let name = sanitize_zip_name(&payload.file_name);

    let paths = app.path();
    let candidates: Vec<PathBuf> = [paths.download_dir(), paths.desktop_dir()]
        .into_iter()
        .flatten()
        .filter(|d| d.is_dir())
        .chain(paths.temp_dir().ok())
        .collect();
    for dir in candidates {
        match write_unique(&dir, &name, &bytes) {
            Ok(saved) => {
                if let Ok(mut list) = exports.0.lock() {
                    list.push(saved.clone());
                }
                return Ok(saved.display().to_string());
            }
            Err(e) => tracing::warn!("could not save diagnostics to {}: {e}", dir.display()),
        }
    }
    Err(internal_err())
}

/// Opens Explorer with the exported archive selected. Only paths saved by
/// `ipc_export_diagnostics` in this session are accepted.
#[tauri::command]
fn reveal_exported_file(path: String, exports: State<'_, ExportedFiles>) -> Result<(), String> {
    let target = PathBuf::from(&path);
    let known = exports
        .0
        .lock()
        .map(|list| list.iter().any(|p| p == &target))
        .unwrap_or(false);
    if !known || !target.is_file() {
        return Err(rpc_error("invalid_argument"));
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let explorer = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("explorer.exe"))
            .unwrap_or_else(|| PathBuf::from("explorer.exe"));
        std::process::Command::new(explorer)
            .raw_arg(format!("/select,\"{}\"", target.display()))
            .spawn()
            .map_err(|_| internal_err())?;
    }
    Ok(())
}

#[tauri::command]
fn take_pending_deep_link(pending: State<'_, PendingDeepLink>) -> Option<String> {
    pending.0.lock().ok().and_then(|mut slot| slot.take())
}

#[tauri::command]
fn show_os_notification(app: AppHandle, title: String, body: String) -> Result<(), String> {
    use tauri_plugin_notification::NotificationExt;
    let title: String = title.chars().take(120).collect();
    let body: String = body.chars().take(400).collect();
    app.notification()
        .builder()
        .title(title)
        .body(body)
        .show()
        .map_err(|_| internal_err())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TrayTexts {
    open: String,
    toggle_bypass: String,
    toggle_vpn: String,
    quit: String,
    tooltip: String,
}

/// Localized tray menu + tooltip (texts come from locales/*.json via the UI) and the status dot
/// on the icon. `indicator` is `None` while the UI has no real status yet: the icon stays as is.
#[tauri::command]
fn update_tray(
    app: AppHandle,
    items: State<'_, TrayMenuItems>,
    shown: State<'_, TrayIndicatorState>,
    texts: TrayTexts,
    indicator: Option<TrayIndicator>,
) -> Result<(), String> {
    let _ = items.open.set_text(texts.open);
    let _ = items.toggle_bypass.set_text(texts.toggle_bypass);
    let _ = items.toggle_vpn.set_text(texts.toggle_vpn);
    let _ = items.quit.set_text(texts.quit);
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_tooltip(Some(texts.tooltip));
        if let Some(indicator) = indicator {
            apply_tray_indicator(&app, &tray, &shown, indicator);
        }
    }
    Ok(())
}

fn show_main(app: &AppHandle) {
    if let Some(tray) = app.get_webview_window("tray") {
        let _ = tray.hide();
    }
    if let Some(main) = app.get_webview_window("main") {
        let _ = main.show();
        let _ = main.unminimize();
        let _ = main.set_focus();
    }
}

#[tauri::command]
async fn show_main_window(app: AppHandle, tab: Option<String>) -> Result<(), String> {
    show_main(&app);
    if let Some(t) = tab {
        let _ = app.emit_to("main", "reopen:navigate", t);
    }
    Ok(())
}

/// "Repair" on the Service-down screen: runs `reopen-service.exe --repair` (idempotent: creates
/// or updates the Windows service and starts it) through the UAC prompt and waits for it. Only
/// ever triggered by the user's click; the path and arguments are fixed here.
#[tauri::command]
async fn repair_service_elevated(app: AppHandle) -> Result<(), String> {
    #[cfg(windows)]
    {
        let exe = find_service_binary().ok_or_else(|| SERVICE_BINARY_MISSING.to_string())?;
        // Owned by the main window so the UAC prompt comes to the front.
        let owner = app
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map_or(0, |hwnd| hwnd.0 as isize);
        let outcome = tauri::async_runtime::spawn_blocking(move || {
            elevate::run_elevated(&exe, "--repair", owner, REPAIR_TIMEOUT)
        })
        .await
        .map_err(|_| REPAIR_FAILED.to_string())?;
        match outcome {
            Ok(0) => Ok(()),
            Ok(code) => {
                tracing::warn!("reopen-service --repair exited with code {code}");
                Err(REPAIR_FAILED.to_string())
            }
            Err(elevate::ElevateError::Cancelled) => Err(REPAIR_CANCELLED.to_string()),
            Err(elevate::ElevateError::NotFound) => Err(SERVICE_BINARY_MISSING.to_string()),
            Err(elevate::ElevateError::Failed) => {
                tracing::warn!("reopen-service --repair could not be run or timed out");
                Err(REPAIR_FAILED.to_string())
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (app, REPAIR_CANCELLED, REPAIR_FAILED, REPAIR_TIMEOUT, find_service_binary);
        Err(SERVICE_BINARY_MISSING.to_string())
    }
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

/// Stores a `reopen://` link for the UI and brings the main window forward. The UI asks the
/// user to confirm before anything is imported (Section 7.2).
fn accept_deep_links(app: &AppHandle, urls: Vec<String>) {
    let link = urls
        .into_iter()
        .filter(|u| u.len() <= 16 * 1024 && u.to_ascii_lowercase().starts_with("reopen://"))
        .last();
    let Some(link) = link else { return };
    if let Some(pending) = app.try_state::<PendingDeepLink>() {
        if let Ok(mut slot) = pending.0.lock() {
            *slot = Some(link);
        }
    }
    show_main(app);
    let _ = app.emit_to("main", "reopen:deep-link", ());
}

// ---------------------------------------------------------------------------------- events

fn report_connection(app: &AppHandle, last: &mut Option<bool>, connected: bool) {
    // "connected" is sent on every (re)subscribe so the UI re-hydrates after a gap;
    // "disconnected" only on transitions.
    if connected || *last != Some(false) {
        let _ = app.emit("reopen:service-connection", ServiceConnection { connected });
    }
    *last = Some(connected);
}

async fn run_event_subscription_loop(app: AppHandle) {
    #[cfg(windows)]
    {
        let mut backoff_ms = 500u64;
        let mut last: Option<bool> = None;
        let mut retry_now = false;
        loop {
            match connect_pipe().await {
                Ok(client) => {
                    let (read_half, mut write_half) = tokio::io::split(client);
                    let id = NEXT_RPC_ID.fetch_add(1, Ordering::Relaxed);
                    let env = RpcEnvelope {
                        id,
                        request: RpcRequest::SubscribeEvents,
                    };
                    let mut subscribed = false;
                    if let Ok(mut payload) = serde_json::to_string(&env) {
                        payload.push('\n');
                        if write_half.write_all(payload.as_bytes()).await.is_ok()
                            && write_half.flush().await.is_ok()
                        {
                            let mut reader = BufReader::new(read_half);
                            let mut line = String::new();
                            // First line is the RpcResponse ack for SubscribeEvents.
                            let ack_ok = matches!(reader.read_line(&mut line).await, Ok(n) if n > 0)
                                && serde_json::from_str::<RpcResponse>(&line)
                                    .map(|r| r.error.is_none())
                                    .unwrap_or(false);
                            if ack_ok {
                                subscribed = true;
                                backoff_ms = 500;
                                report_connection(&app, &mut last, true);
                                loop {
                                    line.clear();
                                    match reader.read_line(&mut line).await {
                                        Ok(0) | Err(_) => break,
                                        Ok(_) => {
                                            if let Ok(evt) =
                                                serde_json::from_str::<ServiceEvent>(&line)
                                            {
                                                if let ServiceEvent::StatusChanged(ref st) = evt {
                                                    autostart::sync(st.settings.autostart);
                                                }
                                                let _ = app.emit("reopen:service-event", evt);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if subscribed {
                        // The stream dropped (service restart, lagging subscriber…): try to
                        // resubscribe quickly before telling the UI the service is gone. The
                        // short pause keeps a service that keeps closing the stream from
                        // turning this into a busy loop.
                        retry_now = true;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue;
                    }
                    report_connection(&app, &mut last, false);
                    backoff_ms = (backoff_ms * 2).min(5_000);
                }
                Err(_) => {
                    if retry_now {
                        retry_now = false;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        continue;
                    }
                    report_connection(&app, &mut last, false);
                    backoff_ms = (backoff_ms * 2).min(5_000);
                }
            }
            retry_now = false;
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }
    #[cfg(not(windows))]
    {
        let mut last = None;
        report_connection(&app, &mut last, false);
    }
}

// ---------------------------------------------------------------------------------- app

pub fn run() {
    let start_in_tray = std::env::args().any(|a| a == "--tray");

    tauri::Builder::default()
        // Must be the first plugin: a second launch (or a reopen:// link) is forwarded here.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            if !argv.iter().any(|a| a == "--tray") {
                show_main(app);
            }
        }))
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(PendingDeepLink::default())
        .manage(updates::UpdateState::default())
        .manage(ExportedFiles::default())
        .manage(TrayIndicatorState::default())
        .setup(move |app| {
            if start_in_tray {
                if let Some(main) = app.get_webview_window("main") {
                    let _ = main.hide();
                }
            }

            // Placeholder labels; the UI replaces them with localized text via `update_tray`.
            let open_item = MenuItem::with_id(app, "open", "Reopen", true, None::<&str>)?;
            let toggle_bypass =
                MenuItem::with_id(app, "toggle_bypass", "Bypass", true, None::<&str>)?;
            let toggle_vpn = MenuItem::with_id(app, "toggle_vpn", "VPN", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &toggle_bypass, &toggle_vpn, &quit_item])?;
            app.manage(TrayMenuItems {
                open: open_item.clone(),
                toggle_bypass: toggle_bypass.clone(),
                toggle_vpn: toggle_vpn.clone(),
                quit: quit_item.clone(),
            });

            // Plain icon until the UI reports the first real status (then a status dot is drawn).
            let mut tray_builder = TrayIconBuilder::with_id(TRAY_ID)
                .menu(&menu)
                .tooltip("Reopen")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main(app),
                    "toggle_bypass" => {
                        let _ = app.emit_to("main", "reopen:tray-toggle-bypass", ());
                    }
                    "toggle_vpn" => {
                        let _ = app.emit_to("main", "reopen:tray-toggle-vpn", ());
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

            // reopen://import?url=… (Section 7.2). The installer registers the scheme; debug
            // builds only do it on request so a dev exe path never lands in the registry.
            if cfg!(debug_assertions) && registry_writes_allowed() {
                if let Err(e) = app.deep_link().register_all() {
                    tracing::warn!("could not register reopen:// in dev: {e}");
                }
            }
            let link_app = app.handle().clone();
            app.deep_link().on_open_url(move |event| {
                let urls = event.urls().into_iter().map(|u| u.to_string()).collect();
                accept_deep_links(&link_app, urls);
            });
            if let Ok(Some(urls)) = app.deep_link().get_current() {
                accept_deep_links(
                    app.handle(),
                    urls.into_iter().map(|u| u.to_string()).collect(),
                );
            }

            // Subscribe to ReopenService event stream over named pipe (Section 3.4: zero UI polling)
            let event_app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                run_event_subscription_loop(event_app).await;
            });

            // New version from GitHub Releases: checked at most once a day.
            let update_app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                updates::run_update_loop(update_app).await;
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
            reveal_exported_file,
            take_pending_deep_link,
            show_os_notification,
            update_tray,
            show_main_window,
            repair_service_elevated,
            updates::update_status,
            updates::update_download,
            updates::update_install
        ])
        .run(tauri::generate_context!())
        .expect("error while running Reopen desktop application");
}

#[cfg(test)]
mod tests {
    /// Live check against an installed, running ReopenService (run manually with --ignored).
    #[cfg(windows)]
    #[tokio::test]
    #[ignore]
    async fn live_pipe_identity_check_accepts_installed_service() {
        let client = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(reopen_ipc::PIPE_NAME)
            .expect("service pipe");
        assert!(super::reopen_service_pid().is_some(), "SCM pid");
        assert!(super::pipe_server_is_ours(&client), "identity check");
    }

    use super::*;

    #[test]
    fn zip_names_are_sanitized() {
        assert_eq!(
            sanitize_zip_name("reopen-diagnostics-20261128-101010.zip"),
            "reopen-diagnostics-20261128-101010.zip"
        );
        assert_eq!(sanitize_zip_name(r"..\..\evil.zip"), "evil.zip");
        assert_eq!(sanitize_zip_name("../../etc/passwd"), "passwd.zip");
        assert_eq!(sanitize_zip_name(""), "reopen-diagnostics.zip");
        assert_eq!(sanitize_zip_name("a b\"c.zip"), "abc.zip");
    }

    fn pixel(rgba: &[u8], w: u32, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * w + x) * 4) as usize;
        [rgba[i], rgba[i + 1], rgba[i + 2], rgba[i + 3]]
    }

    #[test]
    fn status_dot_is_drawn_bottom_right_only() {
        let (w, h) = (32u32, 32u32);
        let base: Vec<u8> = [50u8, 60, 70, 255].repeat((w * h) as usize);
        let green = TrayIndicator::Ok.color();
        let out = draw_status_dot(&base, w, h, green);
        assert_eq!(out.len(), base.len());
        // Dot centre (24,24 for a 32-px icon) is exactly the status colour.
        assert_eq!(pixel(&out, w, 24, 24), [green[0], green[1], green[2], 255]);
        // Just inside the outer edge: the dark ring.
        let ring = pixel(&out, w, 24, 31);
        assert!(ring[0] < 30 && ring[1] < 30 && ring[2] < 40, "ring pixel {ring:?}");
        // The rest of the icon is untouched.
        assert_eq!(pixel(&out, w, 0, 0), [50, 60, 70, 255]);
        assert_eq!(pixel(&out, w, 8, 28), [50, 60, 70, 255]);
        assert_eq!(pixel(&out, w, 31, 0), [50, 60, 70, 255]);
    }

    #[test]
    fn status_dot_is_opaque_on_transparent_icons_and_ignores_bad_input() {
        let (w, h) = (16u32, 16u32);
        let clear = vec![0u8; (w * h * 4) as usize];
        let red = TrayIndicator::Err.color();
        let out = draw_status_dot(&clear, w, h, red);
        assert_eq!(pixel(&out, w, 12, 12), [red[0], red[1], red[2], 255]);
        assert_eq!(pixel(&out, w, 0, 0), [0, 0, 0, 0]);
        // A buffer that does not match the size is returned unchanged.
        assert_eq!(draw_status_dot(&[1, 2, 3], 16, 16, red), vec![1, 2, 3]);
    }

    #[test]
    fn tray_indicator_parses_ui_badge_variants() {
        for (raw, want) in [
            ("ok", TrayIndicator::Ok),
            ("vpn", TrayIndicator::Vpn),
            ("err", TrayIndicator::Err),
            ("idle", TrayIndicator::Idle),
            ("scan", TrayIndicator::Scan),
        ] {
            let got: TrayIndicator = serde_json::from_value(serde_json::json!(raw)).unwrap();
            assert_eq!(got, want);
        }
        assert!(serde_json::from_value::<TrayIndicator>(serde_json::json!("green")).is_err());
    }

    #[test]
    fn write_unique_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("reopen-desktop-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = write_unique(&dir, "x.zip", b"1").unwrap();
        let b = write_unique(&dir, "x.zip", b"2").unwrap();
        assert_ne!(a, b);
        assert_eq!(std::fs::read(&a).unwrap(), b"1");
        assert_eq!(std::fs::read(&b).unwrap(), b"2");
        let _ = std::fs::remove_dir_all(dir);
    }
}
