//! Self-registration of ReopenService (used by the NSIS installer and the "Repair" button):
//!
//! * `reopen-service.exe --install [--owner-sid S-1-5-21-...]` — data dir + ACL, owner SID,
//!   create/update the service (delayed auto start, restart on failure) and start it.
//! * `reopen-service.exe --repair` — same as install (idempotent), used from the UI with UAC.
//! * `reopen-service.exe --stop` — stop and wait (installer, before replacing files).
//! * `reopen-service.exe --uninstall` — stop (the service restores DNS on stop), delete the
//!   service, unload WinDivert if nobody else uses it, remove `%ProgramData%\Reopen`.
//!
//! All of these require Administrator rights; they are never run by the service itself.

#![cfg(windows)]

use crate::netcfg;
use crate::paths::Paths;
use std::ffi::OsString;
use std::time::{Duration, Instant};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

pub const SERVICE_NAME: &str = "ReopenService";
const DISPLAY_NAME: &str = "Reopen Network Service";
const DESCRIPTION: &str = "Reopen: local DPI bypass and VPN routing service";

/// Well-known SIDs (names like "Administrators" are localized, e.g. «Администраторы»).
const SID_SYSTEM: &str = "*S-1-5-18";
const SID_ADMINS: &str = "*S-1-5-32-544";

fn is_valid_user_sid(s: &str) -> bool {
    let re = regex::Regex::new(r"^S-1-5-21(-\d{1,10}){3,5}$").expect("static regex");
    re.is_match(s)
}

fn current_user_sid() -> Option<String> {
    let exe = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("whoami.exe");
    let out = std::process::Command::new(exe)
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let sid = text.trim().rsplit(',').next()?.trim().trim_matches('"').to_string();
    is_valid_user_sid(&sid).then_some(sid)
}

fn icacls_exe() -> std::path::PathBuf {
    std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("icacls.exe")
}

/// Gives `dir` a protected DACL with exactly `grants` (icacls SID specs such as `*S-1-5-18`,
/// full control, inherited by everything below) and makes every existing child inherit it.
///
/// The grant must NOT be applied with `/T`: on a file, `/inheritance:r` strips the inherited
/// ACEs while the `(OI)(CI)` grant is silently dropped, leaving an empty DACL that nobody —
/// not even SYSTEM — can read. That is how a second `--install`/`--repair` used to lock the
/// service out of `owner.sid` (pipe then opened for SYSTEM/Administrators only).
fn apply_dir_acl(dir: &std::path::Path, grants: &[&str]) -> Result<(), String> {
    let icacls = icacls_exe();
    let mut cmd = std::process::Command::new(&icacls);
    cmd.arg(dir).args(["/inheritance:r", "/grant:r"]);
    for sid in grants {
        cmd.arg(format!("{sid}:(OI)(CI)F"));
    }
    let status = cmd
        .args(["/C", "/Q"])
        .stdout(std::process::Stdio::null())
        .status()
        .map_err(|e| format!("icacls: {e}"))?;
    if !status.success() {
        return Err("icacls failed".into());
    }
    // Children: drop explicit ACEs and inherit from the folder (also heals files that older
    // builds left with an empty DACL). Fails harmlessly on an empty folder.
    let _ = std::process::Command::new(&icacls)
        .arg(dir.join("*"))
        .args(["/reset", "/T", "/C", "/Q"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    Ok(())
}

fn prepare_data_dir(paths: &Paths, owner_sid: Option<String>) -> Result<(), String> {
    for d in [paths.data_dir.clone(), paths.hostlists_dir(), paths.logs_dir()] {
        std::fs::create_dir_all(&d).map_err(|e| format!("create {}: {e}", d.display()))?;
    }
    // Take ownership first: a standard user could have pre-created the folder and kept
    // WRITE_DAC as its owner.
    let _ = std::process::Command::new(icacls_exe())
        .arg(&paths.data_dir)
        .args(["/setowner", SID_ADMINS, "/T", "/C", "/Q"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    apply_dir_acl(&paths.data_dir, &[SID_SYSTEM, SID_ADMINS])?;
    let sid = owner_sid
        .filter(|s| is_valid_user_sid(s))
        .or_else(current_user_sid);
    if let Some(sid) = sid {
        let file = paths.owner_sid_file();
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, sid).map_err(|e| format!("owner.sid: {e}"))?;
    }
    Ok(())
}

fn wait_for_state(service: &windows_service::service::Service, want: ServiceState, max: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < max {
        match service.query_status() {
            Ok(s) if s.current_state == want => return true,
            Ok(_) => std::thread::sleep(Duration::from_millis(300)),
            Err(_) => return false,
        }
    }
    false
}

/// Creates or updates the service and starts it. Idempotent.
pub fn install(owner_sid: Option<String>) -> Result<(), String> {
    let paths = Paths::detect();
    prepare_data_dir(&paths, owner_sid)?;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("open SCM: {e}"))?;
    let access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::QUERY_CONFIG;
    let service = match manager.open_service(SERVICE_NAME, access) {
        Ok(s) => {
            s.change_config(&info).map_err(|e| format!("change config: {e}"))?;
            s
        }
        Err(_) => manager
            .create_service(&info, access)
            .map_err(|e| format!("create service: {e}"))?,
    };
    let _ = service.set_description(DESCRIPTION);
    let _ = service.set_delayed_auto_start(true);
    let _ = service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(2),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(60),
            },
        ]),
    });
    // Repair = restart: a running service picks up restored files / new config only on start.
    let running = service
        .query_status()
        .map(|s| s.current_state != ServiceState::Stopped)
        .unwrap_or(false);
    if running {
        let _ = service.stop();
        if !wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(30)) {
            force_kill_service_process(&service);
        }
    }
    service
        .start::<&str>(&[])
        .map_err(|e| format!("start service: {e}"))?;
    if !wait_for_state(&service, ServiceState::Running, Duration::from_secs(20)) {
        return Err("service did not reach Running".into());
    }
    Ok(())
}

/// True if ReopenService is installed and not stopped.
pub fn service_running() -> bool {
    let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) else {
        return false;
    };
    manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .and_then(|s| s.query_status())
        .map(|st| st.current_state != ServiceState::Stopped)
        .unwrap_or(false)
}

/// Last resort when the service ignores stop: terminate its process (the Job Object then kills
/// winws2 / sing-box with it).
fn force_kill_service_process(service: &windows_service::service::Service) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    if let Ok(st) = service.query_status() {
        if let Some(pid) = st.process_id {
            unsafe {
                let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !h.is_null() {
                    TerminateProcess(h, 1);
                    CloseHandle(h);
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

/// Kills winws2.exe / sing-box.exe started from our install folder (never someone else's).
fn kill_our_children(install_dir: &std::path::Path) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE,
    };
    let prefix = install_dir.to_string_lossy().to_ascii_lowercase();
    for (pid, name) in crate::supervisor::list_running_processes() {
        let n = name.to_ascii_lowercase();
        if n != "winws2.exe" && n != "sing-box.exe" {
            continue;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE, 0, pid);
            if h.is_null() {
                continue;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
                let path = String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
                if path.starts_with(&prefix) {
                    TerminateProcess(h, 1);
                }
            }
            CloseHandle(h);
        }
    }
}

/// Restores DNS from a leftover snapshot (service crashed or could not stop in time).
fn restore_leftover_dns(paths: &Paths) {
    use reopen_core::dns::{load_snapshot, plan_restore_dns, DnsCommandRunner};
    if let Ok(Some(snap)) = load_snapshot(&paths.dns_snapshot_file()) {
        if snap.applied_safe_dns {
            let runner = netcfg::SystemDnsRunner;
            for cmd in plan_restore_dns(&snap) {
                let _ = runner.run(&cmd);
            }
        }
        let _ = std::fs::remove_file(paths.dns_snapshot_file());
    }
}

/// Stops the service and waits for it (used before files are replaced on upgrade).
pub fn stop() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("open SCM: {e}"))?;
    let Ok(service) = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)
    else {
        return Ok(()); // not installed
    };
    if service
        .query_status()
        .map(|s| s.current_state != ServiceState::Stopped)
        .unwrap_or(false)
    {
        let _ = service.stop();
        if !wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(30)) {
            force_kill_service_process(&service);
            kill_our_children(&Paths::detect().install_dir);
            restore_leftover_dns(&Paths::detect());
        }
    }
    Ok(())
}

/// Stops and deletes the service, unloads WinDivert if unused, removes service data.
pub fn uninstall() -> Result<(), String> {
    let paths = Paths::detect();
    if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        if let Ok(service) = manager.open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        ) {
            if service
                .query_status()
                .map(|s| s.current_state != ServiceState::Stopped)
                .unwrap_or(false)
            {
                // On stop the service kills its children and restores DNS from the snapshot.
                let _ = service.stop();
                if !wait_for_state(&service, ServiceState::Stopped, Duration::from_secs(30)) {
                    force_kill_service_process(&service);
                }
            }
            service.delete().map_err(|e| format!("delete service: {e}"))?;
        }
    }
    // Whatever the service could not do itself (crash, stuck stop): do it here, as admin.
    kill_our_children(&paths.install_dir);
    restore_leftover_dns(&paths);
    let _ = std::fs::remove_file(paths.singbox_config_file());
    // Leave WinDivert alone if another bypass tool still runs.
    let others = crate::supervisor::list_running_process_names()
        .iter()
        .any(|n| {
            let n = n.to_ascii_lowercase();
            n == "winws.exe" || n == "winws2.exe" || n == "goodbyedpi.exe"
        });
    if !others {
        netcfg::stop_windivert_driver();
    }
    if paths.data_dir.exists() {
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    }
    Ok(())
}

/// Parses `--owner-sid <SID>` from argv.
pub fn owner_sid_arg(args: &[String]) -> Option<String> {
    args.iter()
        .position(|a| a == "--owner-sid")
        .and_then(|i| args.get(i + 1).cloned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sid_validation() {
        assert!(is_valid_user_sid("S-1-5-21-1004336348-1177238915-682003330-1001"));
        assert!(!is_valid_user_sid("S-1-1-0"));
        assert!(!is_valid_user_sid("S-1-5-21-1 & calc"));
        assert_eq!(
            owner_sid_arg(&["x".into(), "--owner-sid".into(), "S-1-5-21-1-2-3-4".into()]),
            Some("S-1-5-21-1-2-3-4".into())
        );
    }

    /// Regression: re-applying the ACL to a folder that already has files must leave them
    /// readable (the old `/T` variant left them with an empty DACL).
    #[test]
    fn reapplying_acl_keeps_existing_files_readable() {
        let Some(me) = current_user_sid() else { return };
        let dir = std::env::temp_dir().join(format!("reopen-acl-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("logs")).unwrap();
        std::fs::write(dir.join("owner.sid"), "x").unwrap();
        std::fs::write(dir.join("logs").join("service.log"), "y").unwrap();
        let grant = format!("*{me}");
        apply_dir_acl(&dir, &[&grant]).unwrap();
        apply_dir_acl(&dir, &[&grant]).unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("owner.sid")).unwrap(), "x");
        assert_eq!(std::fs::read_to_string(dir.join("logs").join("service.log")).unwrap(), "y");
        std::fs::write(dir.join("new.txt"), "z").unwrap();
        assert_eq!(std::fs::read_to_string(dir.join("new.txt")).unwrap(), "z");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
