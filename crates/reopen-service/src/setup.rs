//! Self-registration of ReopenService (used by the NSIS installer and the "Repair" button):
//!
//! * `reopen-service.exe --install [--owner-sid S-1-5-21-...]` — data dir + ACL, owner SID,
//!   create/update the service (starts with Windows, restarts on failure) and start it.
//! * `reopen-service.exe --repair` — same as install (idempotent), used from the UI with UAC.
//! * `reopen-service.exe --stop` — stop the service and free every installed file, the WinDivert
//!   driver included. The installer runs this from the NEW version, so it also works for
//!   upgrades from versions that could not do it themselves.
//! * `reopen-service.exe --uninstall [--purge]` — stop (the service restores DNS on stop), delete
//!   the service, unload WinDivert if nobody else uses it. The settings in `%ProgramData%\Reopen`
//!   stay for the next installation unless `--purge` is given.
//!
//! All of these require Administrator rights; they are never run by the service itself.

#![cfg(windows)]

use crate::acl::validate_owner_sid;
use crate::netcfg;
use crate::paths::Paths;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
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
    validate_owner_sid(s).is_ok()
}

/// SID of the user whose desktop this runs on. The UAC prompt may have been answered with the
/// password of another (administrator) account, and that is not who will open the app.
fn desktop_user_sid() -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{LookupAccountNameW, SID_NAME_USE};
    use windows_sys::Win32::System::RemoteDesktop::{
        ProcessIdToSessionId, WTSDomainName, WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName,
        WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    // SAFETY: `text` points to a NUL-terminated string allocated by the called function.
    unsafe fn read_wide(text: *const u16) -> String {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(text, len))
    }
    fn session_text(session: u32, class: WTS_INFO_CLASS) -> Option<String> {
        let mut buffer: *mut u16 = std::ptr::null_mut();
        let mut bytes = 0u32;
        // SAFETY: on success `buffer` is a string that must be released with WTSFreeMemory.
        unsafe {
            if WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, class, &mut buffer, &mut bytes) == 0
                || buffer.is_null()
            {
                return None;
            }
            let text = read_wide(buffer);
            WTSFreeMemory(buffer as _);
            Some(text).filter(|t| !t.is_empty())
        }
    }

    let mut session = 0u32;
    // SAFETY: plain call with an out parameter.
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0 {
        return None;
    }
    let user = session_text(session, WTSUserName)?;
    let account = match session_text(session, WTSDomainName) {
        Some(domain) => format!("{domain}\\{user}"),
        None => user,
    };
    let account: Vec<u16> = account.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sid = [0u8; 256];
    let mut sid_len = sid.len() as u32;
    let mut domain = [0u16; 256];
    let mut domain_len = domain.len() as u32;
    let mut kind: SID_NAME_USE = 0;
    // SAFETY: every buffer is alive for the calls and its real size is passed along; the string
    // from ConvertSidToStringSidW is released with LocalFree.
    let text = unsafe {
        if LookupAccountNameW(
            std::ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr() as _,
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        ) == 0
        {
            return None;
        }
        let mut out: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid.as_mut_ptr() as _, &mut out) == 0 || out.is_null() {
            return None;
        }
        let text = read_wide(out);
        LocalFree(out as _);
        text
    };
    is_valid_user_sid(&text).then_some(text)
}

/// SID of the account this process runs under.
fn current_user_sid() -> Option<String> {
    let exe = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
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

/// Whose app may talk to the service: the given user, else the one at the desktop, else whoever
/// it was before, else the account that runs the installer.
fn choose_owner(
    given: Option<String>,
    desktop: impl FnOnce() -> Option<String>,
    saved: Option<String>,
    current: impl FnOnce() -> Option<String>,
) -> Option<String> {
    let valid = |s: String| validate_owner_sid(&s).ok();
    given
        .and_then(valid)
        .or_else(desktop)
        .or_else(|| saved.and_then(valid))
        .or_else(current)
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
    let file = paths.owner_sid_file();
    let saved = std::fs::read_to_string(&file).ok();
    if let Some(sid) = choose_owner(owner_sid, desktop_user_sid, saved, current_user_sid) {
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
    // Not "delayed": blocked sites should open right after login, not two minutes later.
    let _ = service.set_delayed_auto_start(false);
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
    // Also when the service gives up by itself with an error, not only when it crashes.
    let _ = service.set_failure_actions_on_non_crash_failures(true);
    // Repair = restart: a running service picks up restored files / new config only on start.
    stop_and_wait(&service);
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

/// Stops the service and waits until its process is gone, so that its files can be replaced.
/// If it ignores the request the process is terminated (the Job Object then takes winws2 and
/// sing-box down with it).
fn stop_and_wait(service: &windows_service::service::Service) {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    let Ok(status) = service.query_status() else { return };
    if status.current_state == ServiceState::Stopped {
        return;
    }
    // SAFETY: the handle is checked for null and closed exactly once below.
    let process = status
        .process_id
        .map(|pid| unsafe { OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_TERMINATE, 0, pid) })
        .filter(|h| !h.is_null());
    let _ = service.stop();
    let stopped = wait_for_state(service, ServiceState::Stopped, Duration::from_secs(30));
    if let Some(process) = process {
        // SAFETY: `process` is the open handle from above.
        unsafe {
            let ended = stopped && WaitForSingleObject(process, 5_000) == WAIT_OBJECT_0;
            if !ended {
                TerminateProcess(process, 1);
                WaitForSingleObject(process, 5_000);
            }
            CloseHandle(process);
        }
    }
}

/// Folder in a service's image path: `"C:\Program Files\Reopen\reopen-service.exe"` has quotes
/// around it when there are spaces inside.
fn image_dir(image_path: &str) -> Option<PathBuf> {
    let path = image_path.trim();
    let exe = match path.strip_prefix('"') {
        Some(rest) => rest.split('"').next()?,
        None => path,
    };
    Path::new(exe)
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

/// Paths of the installed service. During an upgrade this program runs from the installer's
/// temporary folder, so the folder is taken from the service registration.
fn installed_paths() -> Paths {
    let mut paths = Paths::detect();
    let registered = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(SERVICE_NAME, ServiceAccess::QUERY_CONFIG))
        .and_then(|s| s.query_config())
        .ok()
        .and_then(|c| image_dir(&c.executable_path.to_string_lossy()));
    if let Some(dir) = registered {
        paths.install_dir = dir;
    }
    paths
}

/// Kills winws2.exe / sing-box.exe started from our install folder (never someone else's).
fn kill_our_children(install_dir: &std::path::Path) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    let prefix = format!("{}\\", install_dir.to_string_lossy().trim_end_matches('\\').to_ascii_lowercase());
    for process in crate::supervisor::list_running_processes() {
        let n = process.name.to_ascii_lowercase();
        if n != "winws2.exe" && n != "sing-box.exe" {
            continue;
        }
        unsafe {
            let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;
            let h = OpenProcess(access, 0, process.pid);
            if h.is_null() {
                continue;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
                let path = String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
                if path.starts_with(&prefix) {
                    TerminateProcess(h, 1);
                    WaitForSingleObject(h, 3_000);
                }
            }
            CloseHandle(h);
        }
    }
}

/// Whatever the service could not do itself (crash, stuck stop) and the driver, which it leaves
/// loaded on purpose: its file stays locked until it is unloaded.
fn release_everything(paths: &Paths) {
    kill_our_children(&paths.install_dir);
    crate::safe_dns::restore(&paths.dns_snapshot_file(), &netcfg::SystemDnsRunner);
    // Leave WinDivert alone while another bypass tool still runs.
    let others = crate::supervisor::list_running_processes().iter().any(|p| {
        ["winws.exe", "winws2.exe", "goodbyedpi.exe"].contains(&p.name.to_ascii_lowercase().as_str())
    });
    let unloaded = !others && netcfg::stop_windivert_driver();
    if !unloaded {
        set_locked_driver_aside(&paths.winws2_dir());
    }
}

/// A loaded driver file cannot be overwritten or deleted, but it can be renamed: then the
/// installer writes the new one next to it. The old copy is removed by a later run.
fn set_locked_driver_aside(winws2_dir: &Path) {
    let aside = winws2_dir.join("WinDivert64.sys.old");
    let _ = std::fs::remove_file(&aside);
    let driver = winws2_dir.join("WinDivert64.sys");
    if driver.is_file() && std::fs::OpenOptions::new().write(true).open(&driver).is_err() {
        let _ = std::fs::rename(&driver, &aside);
    }
}

/// Stops the service and frees its files (used before they are replaced on upgrade).
pub fn stop() -> Result<(), String> {
    let paths = installed_paths();
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("open SCM: {e}"))?;
    if let Ok(service) = manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS | ServiceAccess::STOP) {
        stop_and_wait(&service);
    }
    release_everything(&paths);
    Ok(())
}

/// Stops and deletes the service and unloads WinDivert if unused. With `purge` the settings,
/// found strategies and VPN data go too; otherwise only what the service creates anew.
pub fn uninstall(purge: bool) -> Result<(), String> {
    let paths = installed_paths();
    let mut deleted = Ok(());
    if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        if let Ok(service) = manager.open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
        ) {
            // On stop the service kills its children and restores DNS from the snapshot.
            stop_and_wait(&service);
            deleted = service.delete().map_err(|e| format!("delete service: {e}"));
        }
    }
    release_everything(&paths);
    if purge {
        let _ = std::fs::remove_dir_all(&paths.data_dir);
    } else {
        for dir in [paths.singbox_work_dir(), paths.hostlists_dir(), paths.logs_dir(), paths.diagnostics_dir()] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
    deleted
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

    const USER: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
    const ADMIN: &str = "S-1-5-21-1004336348-1177238915-682003330-1002";

    #[test]
    fn sid_validation() {
        assert!(is_valid_user_sid(USER));
        assert!(!is_valid_user_sid("S-1-1-0"));
        assert!(!is_valid_user_sid("S-1-5-21-1 & calc"));
        assert_eq!(
            owner_sid_arg(&["x".into(), "--owner-sid".into(), "S-1-5-21-1-2-3-4".into()]),
            Some("S-1-5-21-1-2-3-4".into())
        );
    }

    #[test]
    fn owner_is_the_person_at_the_desktop_not_the_admin_who_approved() {
        let user = || Some(USER.to_string());
        let admin = || Some(ADMIN.to_string());
        assert_eq!(choose_owner(None, user, None, admin), user());
        // No desktop (remote deployment): an update keeps the owner it had.
        assert_eq!(choose_owner(None, || None, Some(format!("{USER}\r\n")), admin), user());
        assert_eq!(choose_owner(None, || None, Some("broken".into()), admin), admin());
        assert_eq!(choose_owner(Some(ADMIN.into()), user, None, || None), admin());
        assert_eq!(choose_owner(Some("S-1-1-0".into()), || None, None, || None), None);
    }

    #[test]
    fn desktop_user_lookup_gives_a_valid_sid_or_nothing() {
        if let Some(sid) = desktop_user_sid() {
            assert!(is_valid_user_sid(&sid));
        }
    }

    #[test]
    fn service_folder_comes_from_its_image_path() {
        let dir = PathBuf::from(r"C:\Program Files\Reopen");
        assert_eq!(image_dir(r#""C:\Program Files\Reopen\reopen-service.exe""#), Some(dir.clone()));
        assert_eq!(image_dir(r"C:\Program Files\Reopen\reopen-service.exe"), Some(dir));
        assert_eq!(image_dir("reopen-service.exe"), None);
        assert_eq!(image_dir(""), None);
    }

    #[test]
    fn a_free_driver_file_stays_and_old_copies_go() {
        let dir = std::env::temp_dir().join(format!("reopen-driver-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("WinDivert64.sys"), "new").unwrap();
        std::fs::write(dir.join("WinDivert64.sys.old"), "old").unwrap();
        set_locked_driver_aside(&dir);
        assert!(dir.join("WinDivert64.sys").is_file());
        assert!(!dir.join("WinDivert64.sys.old").exists());
        let _ = std::fs::remove_dir_all(&dir);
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
