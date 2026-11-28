use crate::pipe_server::ServiceStateStore;
use reopen_core::integrity::verify_winws2_bundle;
use reopen_core::scanner::detect_conflict_processes;
use reopen_core::strategy::validate_winws2_args;
use reopen_ipc::ServiceEvent;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// Known anti-cheat processes that conflict with WinDivert (Section 5.8).
const ANTICHEAT_PROCESSES: &[(&str, &str)] = &[
    ("vgc.exe", "Vanguard"),
    ("vgtray.exe", "Vanguard"),
    ("faceitservice.exe", "FACEIT AC"),
    ("faceitclient.exe", "FACEIT AC"),
    ("easyanticheat.exe", "Easy Anti-Cheat"),
    ("easyanticheat_eos.exe", "Easy Anti-Cheat"),
    ("beservice.exe", "BattlEye"),
    ("bedaisy.sys", "BattlEye"),
];

pub const RESTART_BACKOFF_SECS: &[u64] = &[1, 5, 30];
pub const MAX_CRASH_RESTARTS: usize = 3;

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("binary integrity verification failed for {0}")]
    IntegrityFailed(String),
    #[error("winws2 arguments rejected by security allowlist: {0}")]
    AllowlistRejected(String),
    #[error("Windows Job Object creation failed")]
    JobObjectFailed,
}

/// Detects active anti-cheat processes from a running process list (Section 5.8).
pub fn detect_anticheat_process(running_processes: &[String]) -> Option<String> {
    let lower: BTreeSet<String> = running_processes
        .iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();
    for &(exe, display) in ANTICHEAT_PROCESSES {
        if lower.contains(exe) {
            return Some(display.to_string());
        }
    }
    None
}

/// Enumerates running Windows process executable names via ToolHelp32 (read-only, no admin required).
#[cfg(windows)]
pub fn list_running_process_names() -> Vec<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut names = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return names;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            if let Ok(name) = String::from_utf16(&entry.szExeFile[..len]) {
                if !name.is_empty() {
                    names.push(name);
                }
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe {
        CloseHandle(snap);
    }
    names
}

#[cfg(not(windows))]
pub fn list_running_process_names() -> Vec<String> {
    Vec::new()
}

/// RAII wrapper around a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
/// Ensures child processes (`winws2.exe`, `sing-box.exe`) are terminated immediately by the OS
/// if `ReopenService` crashes or exits unexpectedly.
#[cfg(windows)]
pub struct ChildJobObject {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
unsafe impl Send for ChildJobObject {}
#[cfg(windows)]
unsafe impl Sync for ChildJobObject {}

#[cfg(windows)]
impl ChildJobObject {
    pub fn new() -> Result<Self, SupervisorError> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(SupervisorError::JobObjectFailed);
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            unsafe {
                CloseHandle(handle);
            }
            return Err(SupervisorError::JobObjectFailed);
        }
        Ok(Self { handle })
    }

    pub fn assign_process_raw(
        &self,
        process_handle: windows_sys::Win32::Foundation::HANDLE,
    ) -> bool {
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        unsafe { AssignProcessToJobObject(self.handle, process_handle) != 0 }
    }
}

#[cfg(windows)]
impl Drop for ChildJobObject {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// Crash restart backoff controller implementing Section 5.7 (1s, 5s, 30s; max 3 -> error state).
#[derive(Debug, Default, Clone)]
pub struct RestartBackoff {
    consecutive_crashes: usize,
}

impl RestartBackoff {
    pub fn record_crash(&mut self) -> Option<Duration> {
        if self.consecutive_crashes >= MAX_CRASH_RESTARTS {
            return None;
        }
        let secs = RESTART_BACKOFF_SECS[self.consecutive_crashes];
        self.consecutive_crashes += 1;
        Some(Duration::from_secs(secs))
    }

    pub fn record_stable(&mut self) {
        self.consecutive_crashes = 0;
    }

    pub fn crashes(&self) -> usize {
        self.consecutive_crashes
    }
}

/// Auto-check state machine (Section 5.7): 2 consecutive probe failures for an enabled service
/// triggers background strategy re-selection and a quiet notification on result.
#[derive(Debug, Default, Clone)]
pub struct AutoCheckTracker {
    consecutive_failures: BTreeMap<String, u8>,
}

impl AutoCheckTracker {
    /// Records a check result and returns `true` if the service hit 2 consecutive failures
    /// and should undergo background re-pick.
    pub fn record_probe(&mut self, service_id: &str, ok: bool) -> bool {
        if ok {
            self.consecutive_failures.remove(service_id);
            false
        } else {
            let count = self
                .consecutive_failures
                .entry(service_id.to_string())
                .or_insert(0);
            *count = count.saturating_add(1);
            *count >= 2
        }
    }
}

/// Pre-spawn security gate (Section 3.3): verifies SHA-256 checksum from embedded manifest
/// AND validates `winws2` arguments via allowlist before spawning any privileged child process.
pub fn preflight_winws2_spawn(
    install_dir: &Path,
    hostlists_dir: &Path,
    args: &[String],
    allow_raw_filter: bool,
) -> Result<(), SupervisorError> {
    let bad = verify_winws2_bundle(install_dir)
        .map_err(|e| SupervisorError::IntegrityFailed(e.to_string()))?;
    if !bad.is_empty() {
        return Err(SupervisorError::IntegrityFailed(bad.join(", ")));
    }
    validate_winws2_args(args, install_dir, hostlists_dir, allow_raw_filter)
        .map_err(|e| SupervisorError::AllowlistRejected(e.to_string()))?;
    Ok(())
}

/// Checks which required bundled binaries are missing or altered (e.g., quarantined by antivirus — Screen 16).
pub fn detect_missing_binaries(install_dir: &Path) -> Vec<String> {
    verify_winws2_bundle(install_dir).unwrap_or_default()
}

/// Background watcher for Game Mode anti-cheat pause (Section 5.8) and conflict detection (Section 5.2).
/// Purely read-only process polling every 5 seconds; never modifies network or drivers when inactive.
pub async fn run_background_watchers(store: Arc<ServiceStateStore>) {
    let mut interval = tokio::time::interval(Duration::from_secs(5));
    loop {
        interval.tick().await;
        let running = list_running_process_names();
        let (game_mode_enabled, bypass_on, prev_game, prev_conflicts_len) = {
            let st = store.status.read().await;
            (
                st.settings.game_mode,
                st.bypass_on,
                st.game_pause_active.clone(),
                st.conflicts.len(),
            )
        };

        let detected_ac = if game_mode_enabled {
            detect_anticheat_process(&running)
        } else {
            None
        };
        let detected_conflicts = detect_conflict_processes(&running, bypass_on);

        let game_changed = detected_ac != prev_game;
        let conflicts_changed = detected_conflicts.len() != prev_conflicts_len;

        if game_changed || conflicts_changed {
            let snap = {
                let mut st = store.status.write().await;
                st.game_pause_active = detected_ac.clone();
                st.conflicts = detected_conflicts;
                st.clone()
            };
            if game_changed {
                if let Some(ref ac) = detected_ac {
                    store
                        .log_redacted("info", &format!("Game Mode paused bypass for anti-cheat: {ac}"))
                        .await;
                    let _ = store.events.send(ServiceEvent::Notification {
                        code: "game_mode_paused".into(),
                        service_id: Some(ac.clone()),
                    });
                } else {
                    store
                        .log_redacted("info", "Game Mode resumed after anti-cheat exited")
                        .await;
                }
            }
            let _ = store.events.send(ServiceEvent::StatusChanged(snap));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_anticheat_processes_case_insensitively() {
        assert_eq!(
            detect_anticheat_process(&["explorer.exe".into(), "VGC.EXE".into()]),
            Some("Vanguard".into())
        );
        assert_eq!(
            detect_anticheat_process(&["EasyAntiCheat_EOS.exe".into()]),
            Some("Easy Anti-Cheat".into())
        );
        assert_eq!(
            detect_anticheat_process(&["notepad.exe".into(), "chrome.exe".into()]),
            None
        );
    }

    #[test]
    fn restart_backoff_follows_1s_5s_30s_and_stops_after_3() {
        let mut b = RestartBackoff::default();
        assert_eq!(b.record_crash(), Some(Duration::from_secs(1)));
        assert_eq!(b.record_crash(), Some(Duration::from_secs(5)));
        assert_eq!(b.record_crash(), Some(Duration::from_secs(30)));
        assert_eq!(b.record_crash(), None);
        assert_eq!(b.crashes(), 3);
        b.record_stable();
        assert_eq!(b.record_crash(), Some(Duration::from_secs(1)));
    }

    #[test]
    fn auto_check_requires_two_consecutive_failures_before_repick() {
        let mut tracker = AutoCheckTracker::default();
        assert!(!tracker.record_probe("youtube", false)); // 1st failure — wait
        assert!(tracker.record_probe("youtube", false)); // 2nd consecutive — trigger re-pick
        assert!(!tracker.record_probe("youtube", true)); // recovered — resets counter
        assert!(!tracker.record_probe("youtube", false)); // 1st failure again
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_object_and_process_enumeration_work() {
        let _job = ChildJobObject::new().expect("CreateJobObjectW with KILL_ON_JOB_CLOSE must succeed");
        let procs = list_running_process_names();
        assert!(!procs.is_empty(), "ToolHelp32 should enumerate running Windows processes");
    }
}
