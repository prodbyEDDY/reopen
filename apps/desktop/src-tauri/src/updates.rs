//! App self-update from GitHub Releases (tauri-plugin-updater).
//!
//! The endpoint and the minisign public key live in `tauri.conf.json` (`plugins.updater`).
//! A background loop checks at most once per [`CHECK_INTERVAL`]; the time of the last
//! successful check is kept in the app data dir, so restarts do not trigger extra checks.
//! When a newer signed release is found the UI gets `reopen:update-available` and shows the
//! "Update" button. Nothing is installed without a click: installing runs the NSIS
//! installer (UAC prompt, the hooks stop/start ReopenService) and the app exits.

use serde::Serialize;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_updater::{Update, UpdaterExt};
use tokio::sync::Mutex;

/// At most one check per day.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
/// Let the app and the network settle after login before the first check.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(2 * 60);
/// How often the loop wakes up to see whether a check is due (the app lives in the tray).
const TICK: Duration = Duration::from_secs(60 * 60);
/// Debug builds only check when this env var is set.
const DEV_UPDATER_ENV: &str = "REOPEN_DEV_UPDATER";

pub const EVENT_AVAILABLE: &str = "reopen:update-available";

#[derive(Default)]
pub struct UpdateState(Mutex<Inner>);

#[derive(Default)]
struct Inner {
    update: Option<Update>,
    /// Installer bytes, verified against the signature by the plugin during download.
    bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpdateInfo {
    pub version: String,
    /// The installer is already downloaded, a click installs right away.
    pub ready: bool,
}

fn stamp_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_data_dir()
        .ok()
        .map(|dir| dir.join("last-update-check"))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// A check is due when there was none yet, a day has passed, or the clock went backwards.
pub fn check_due(last: Option<u64>, now: u64) -> bool {
    match last {
        None => true,
        Some(last) if last > now => true,
        Some(last) => now - last >= CHECK_INTERVAL.as_secs(),
    }
}

fn read_last_check(app: &AppHandle) -> Option<u64> {
    let text = std::fs::read_to_string(stamp_path(app)?).ok()?;
    text.trim().parse().ok()
}

fn write_last_check(app: &AppHandle, secs: u64) {
    let Some(path) = stamp_path(app) else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = std::fs::write(&path, secs.to_string()) {
        tracing::warn!("could not save the update check time: {e}");
    }
}

async fn info(state: &UpdateState) -> Option<UpdateInfo> {
    let inner = state.0.lock().await;
    inner.update.as_ref().map(|u| UpdateInfo {
        version: u.version.clone(),
        ready: inner.bytes.is_some(),
    })
}

/// One check against the release endpoint. Returns the newer version, if any.
async fn check_once(app: &AppHandle) -> Result<Option<UpdateInfo>, String> {
    let updater = app.updater().map_err(|e| e.to_string())?;
    let found = updater.check().await.map_err(|e| e.to_string())?;
    write_last_check(app, now_secs());
    let Some(update) = found else {
        return Ok(None);
    };
    let state = app.state::<UpdateState>();
    {
        let mut inner = state.0.lock().await;
        let same = inner.update.as_ref().map(|u| u.version == update.version) == Some(true);
        if !same {
            inner.bytes = None;
            inner.update = Some(update);
        }
    }
    Ok(info(&state).await)
}

pub async fn run_update_loop(app: AppHandle) {
    if cfg!(debug_assertions) && std::env::var_os(DEV_UPDATER_ENV).is_none() {
        return;
    }
    tokio::time::sleep(FIRST_CHECK_DELAY).await;
    loop {
        if check_due(read_last_check(&app), now_secs()) {
            match check_once(&app).await {
                Ok(Some(found)) => {
                    tracing::info!("update available: {}", found.version);
                    let _ = app.emit(EVENT_AVAILABLE, found);
                }
                Ok(None) => tracing::info!("no update available"),
                // Offline or GitHub unreachable: try again on the next tick.
                Err(e) => tracing::warn!("update check failed: {e}"),
            }
        }
        tokio::time::sleep(TICK).await;
    }
}

async fn download(state: &UpdateState) -> Result<(Update, Vec<u8>), String> {
    let update = {
        let inner = state.0.lock().await;
        if let (Some(u), Some(b)) = (&inner.update, &inner.bytes) {
            return Ok((u.clone(), b.clone()));
        }
        inner.update.clone().ok_or("NO_UPDATE")?
    };
    let bytes = update
        .download(|_, _| {}, || {})
        .await
        .map_err(|e| e.to_string())?;
    let mut inner = state.0.lock().await;
    if inner.update.as_ref().map(|u| u.version == update.version) == Some(true) {
        inner.bytes = Some(bytes.clone());
    }
    Ok((update, bytes))
}

/// What the UI should show after (re)loading: the update found by the loop, if any.
#[tauri::command]
pub async fn update_status(state: State<'_, UpdateState>) -> Result<Option<UpdateInfo>, String> {
    Ok(info(&state).await)
}

/// "Automatic" mode: fetch the installer in the background so the click installs at once.
#[tauri::command]
pub async fn update_download(state: State<'_, UpdateState>) -> Result<Option<UpdateInfo>, String> {
    download(&state).await?;
    Ok(info(&state).await)
}

/// Runs the downloaded (signature-verified) installer; the app exits when it starts.
#[tauri::command]
pub async fn update_install(state: State<'_, UpdateState>) -> Result<(), String> {
    let (update, bytes) = download(&state).await?;
    update.install(bytes).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_at_most_once_a_day() {
        let day = CHECK_INTERVAL.as_secs();
        assert!(check_due(None, 1_000));
        assert!(!check_due(Some(1_000), 1_000 + day - 1));
        assert!(check_due(Some(1_000), 1_000 + day));
        // Clock moved backwards: check instead of waiting for years.
        assert!(check_due(Some(5_000), 1_000));
    }
}
