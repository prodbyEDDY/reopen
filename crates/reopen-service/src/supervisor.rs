use crate::pipe_server::ServiceStateStore;
use reopen_core::scanner::detect_conflict_processes;
use reopen_ipc::ServiceEvent;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::time::Instant;

/// Known anti-cheat processes that conflict with WinDivert (Section 5.8).
/// Only processes that run while a protected game runs (not tray apps that start at login, not
/// kernel drivers — those never show up in a process list).
const ANTICHEAT_PROCESSES: &[(&str, &str)] = &[
    ("vgc.exe", "Vanguard"),
    ("faceitservice.exe", "FACEIT AC"),
    ("easyanticheat.exe", "Easy Anti-Cheat"),
    ("easyanticheat_eos.exe", "Easy Anti-Cheat"),
    ("beservice.exe", "BattlEye"),
    ("beservice_x64.exe", "BattlEye"),
];

pub const RESTART_BACKOFF_SECS: &[u64] = &[1, 5, 30];
pub const MAX_CRASH_RESTARTS: usize = 3;
/// After the quick restarts: what blocks the engine now (an antivirus scan, a driver of another
/// program) may well be gone later, and nobody should have to press a button for that.
const SLOW_RESTART_SECS: &[u64] = &[60, 120, 300];

#[derive(Debug, Error)]
pub enum SupervisorError {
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

/// A running process.
#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    /// Process that started it.
    pub parent: u32,
    pub name: String,
}

/// Enumerates running processes via ToolHelp32 (read-only, no admin required).
#[cfg(windows)]
pub fn list_running_processes() -> Vec<ProcessInfo> {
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
                    names.push(ProcessInfo {
                        pid: entry.th32ProcessID,
                        parent: entry.th32ParentProcessID,
                        name,
                    });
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
pub fn list_running_processes() -> Vec<ProcessInfo> {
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

    /// From now on the child ends together with this process, whatever happens to it.
    pub fn assign(&self, child: &tokio::process::Child) -> bool {
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        let Some(process) = child.raw_handle() else {
            return false;
        };
        // SAFETY: both handles are open: the job lives as long as `self`, the process handle as
        // long as `child`.
        unsafe { AssignProcessToJobObject(self.handle, process as _) != 0 }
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
    slow_restarts: usize,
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

    /// Delay before the next start. `true` = the quick restarts did not help: show the error,
    /// and keep trying from time to time.
    pub fn next_restart(&mut self) -> (Duration, bool) {
        if let Some(delay) = self.record_crash() {
            return (delay, false);
        }
        let secs = SLOW_RESTART_SECS[self.slow_restarts.min(SLOW_RESTART_SECS.len() - 1)];
        self.slow_restarts += 1;
        (Duration::from_secs(secs), true)
    }

    pub fn record_stable(&mut self) {
        *self = Self::default();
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

    /// Services that failed once and wait for the second opinion.
    pub fn suspects(&self) -> Vec<String> {
        self.consecutive_failures.keys().cloned().collect()
    }

    pub fn clear(&mut self) {
        self.consecutive_failures.clear();
    }
}

const TICK: Duration = Duration::from_secs(3);
/// A Wi-Fi change produces a burst of events; look once it is over.
const NETWORK_SETTLE: Duration = Duration::from_millis(1500);
const NETWORK_CHECK_EVERY: Duration = Duration::from_secs(60);
const CATALOG_UPDATE_EVERY: Duration = Duration::from_secs(24 * 3600);

/// Background loop of the service (Sections 5.2, 5.7, 5.8):
/// child health + restart backoff, game mode, conflict detection, network changes, auto-check.
pub async fn run_background_watchers(store: Arc<ServiceStateStore>) {
    let engine = Arc::clone(&store.engine);
    let _watch = crate::adapters::watch_network(Arc::clone(&engine.network_changed));
    let mut interval = tokio::time::interval(TICK);
    // After sleep don't fire hundreds of missed ticks back to back.
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_wall = std::time::SystemTime::now();
    let mut next_network_check = Instant::now() + NETWORK_CHECK_EVERY;
    let mut next_catalog_update = Instant::now() + Duration::from_secs(120);
    let mut processes = ProcessWatch::default();
    loop {
        tokio::select! {
            _ = interval.tick() => {}
            _ = engine.network_changed.notified() => {
                next_network_check = next_network_check.min(Instant::now() + NETWORK_SETTLE);
                tokio::time::sleep_until(next_network_check).await;
            }
        }
        // Wake from sleep / hibernate: the wall clock jumped while the loop was frozen.
        let now_wall = std::time::SystemTime::now();
        let gap = now_wall.duration_since(last_wall).unwrap_or_default();
        last_wall = now_wall;
        let woke_up = gap > Duration::from_secs(30);
        if woke_up {
            store.log_redacted("info", "Resumed from sleep: re-checking network").await;
            engine.check_services_soon(Duration::from_secs(20));
        }

        engine.health_tick(&store).await;
        processes.tick(&store).await;

        if woke_up || Instant::now() >= next_network_check {
            next_network_check = Instant::now() + NETWORK_CHECK_EVERY;
            let (e, s) = (Arc::clone(&engine), Arc::clone(&store));
            tokio::spawn(async move {
                e.update_network(&s, woke_up).await;
                // Puts right whatever went wrong or was changed from outside since the last time.
                e.reconcile(&s).await;
            });
        }
        if Instant::now() >= next_catalog_update {
            next_catalog_update = Instant::now() + CATALOG_UPDATE_EVERY;
            let (e, s) = (Arc::clone(&engine), Arc::clone(&store));
            tokio::spawn(async move { e.update_catalog(&s).await });
        }
        // Returns at once unless a check is due.
        let (e, s) = (Arc::clone(&engine), Arc::clone(&store));
        tokio::spawn(async move { e.auto_check_tick(&s).await });
    }
}

/// Watches other programs: anti-cheat (game mode) and conflicting VPN/bypass tools.
#[derive(Default)]
struct ProcessWatch {
    up_labels: Vec<String>,
    up_labels_at: Option<Instant>,
}

impl ProcessWatch {
    async fn tick(&mut self, store: &Arc<ServiceStateStore>) {
        let engine = &store.engine;
        // What we started ourselves is not a conflict.
        let own = std::process::id();
        let running: Vec<String> = tokio::task::spawn_blocking(list_running_processes)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.parent != own)
            .map(|p| p.name)
            .collect();
        let (game_mode_enabled, prev_game, prev_conflicts) = {
            let st = store.status.read().await;
            (
                st.settings.game_mode,
                st.game_pause_active.clone(),
                st.conflicts
                    .iter()
                    .map(|c| c.process_name.clone())
                    .collect::<Vec<_>>(),
            )
        };
        let mut detected_ac = if game_mode_enabled {
            detect_anticheat_process(&running)
        } else {
            None
        };
        // The user turned bypass on anyway while this anti-cheat runs: respect it until it exits.
        match (&detected_ac, engine.game_override()) {
            (None, Some(_)) => engine.set_game_override(None),
            (Some(ac), Some(ov)) if *ac == ov => detected_ac = None,
            _ => {}
        }
        let mut detected_conflicts = detect_conflict_processes(&running, false);
        if detected_conflicts.iter().any(|c| c.reason_code == "ACTIVE_VPN_TUNNEL") {
            if self.up_labels_at.is_none_or(|t| t.elapsed() > Duration::from_secs(15)) {
                self.up_labels = tokio::task::spawn_blocking(crate::adapters::up_adapter_labels)
                    .await
                    .unwrap_or_default();
                self.up_labels_at = Some(Instant::now());
            }
            detected_conflicts.retain(|c| {
                c.reason_code != "ACTIVE_VPN_TUNNEL"
                    || crate::netcfg::vpn_process_has_active_tunnel(&c.process_name, &self.up_labels)
            });
        }
        let names: Vec<String> = detected_conflicts.iter().map(|c| c.process_name.clone()).collect();
        let game_changed = detected_ac != prev_game;
        if !game_changed && names == prev_conflicts {
            return;
        }
        {
            let mut st = store.status.write().await;
            st.game_pause_active = detected_ac.clone();
            st.conflicts = detected_conflicts;
        }
        if let (true, Some(ac)) = (game_changed, &detected_ac) {
            // The driver must not be loaded while the game runs, not even for a check.
            store.scan_cancel.press();
            engine.check_stop.press();
            store
                .log_redacted("info", &format!("Game Mode paused bypass for anti-cheat: {ac}"))
                .await;
            let _ = store.events.send(ServiceEvent::Notification {
                code: "game_mode_paused".into(),
                service_id: Some(ac.clone()),
            });
        } else if game_changed {
            store
                .log_redacted("info", "Game Mode resumed after anti-cheat exited")
                .await;
        }
        store.broadcast_status().await;
        if game_changed {
            engine.reconcile(store).await;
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
        // Tray apps that start at login are not "a game is running".
        assert_eq!(detect_anticheat_process(&["vgtray.exe".into(), "FACEITClient.exe".into()]), None);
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
    fn after_quick_restarts_it_keeps_trying_slowly() {
        let mut b = RestartBackoff::default();
        let mut delays = Vec::new();
        for _ in 0..7 {
            let (delay, give_notice) = b.next_restart();
            delays.push((delay.as_secs(), give_notice));
        }
        assert_eq!(
            delays,
            [(1, false), (5, false), (30, false), (60, true), (120, true), (300, true), (300, true)]
        );
        b.record_stable();
        assert_eq!(b.next_restart(), (Duration::from_secs(1), false));
    }

    #[test]
    fn auto_check_requires_two_consecutive_failures_before_repick() {
        let mut tracker = AutoCheckTracker::default();
        assert!(!tracker.record_probe("youtube", false)); // 1st failure — wait
        assert!(tracker.record_probe("youtube", false)); // 2nd consecutive — trigger re-pick
        assert!(!tracker.record_probe("youtube", true)); // recovered — resets counter
        assert!(!tracker.record_probe("youtube", false)); // 1st failure again
        assert_eq!(tracker.suspects(), ["youtube"]);
        tracker.clear();
        assert!(tracker.suspects().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_object_and_process_enumeration_work() {
        let _job = ChildJobObject::new().expect("CreateJobObjectW with KILL_ON_JOB_CLOSE must succeed");
        let own = std::process::id();
        let procs = list_running_processes();
        assert!(procs.iter().any(|p| p.pid == own), "ToolHelp32 should enumerate running Windows processes");
        let mut child = std::process::Command::new("ping").args(["-n", "3", "127.0.0.1"]).spawn().unwrap();
        let children: Vec<u32> =
            list_running_processes().iter().filter(|p| p.parent == own).map(|p| p.pid).collect();
        assert!(children.contains(&child.id()), "{children:?}");
        let _ = child.kill();
        let _ = child.wait();
    }
}
