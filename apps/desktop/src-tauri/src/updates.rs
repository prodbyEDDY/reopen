//! App self-update from GitHub Releases.
//!
//! `tauri-plugin-updater` reads `latest.json` and checks the minisign signature; the endpoint and
//! the public key live in `tauri.conf.json` (`plugins.updater`). The rest is done here:
//! - a found release and its downloaded installer survive restarts of the app ([`store`]);
//! - a failed check is repeated soon, a cut download continues where it stopped;
//! - in the "automatic" mode the installer is downloaded ahead of the click;
//! - we start the installer ourselves: the plugin hides the windows and drops the tray icon
//!   before the UAC prompt, so answering "No" would leave an invisible app behind;
//! - the next start tells whether the new version is really running.
//!
//! Nothing is installed without a click. The installer shows the UAC prompt, stops and starts
//! ReopenService (see `nsis/hooks.nsh`) and opens the app again.

mod store;

use reopen_core::download::{download_resumable, DownloadOptions};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use store::{Finished, Installing, Saved};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_updater::{Update, UpdaterExt};
use tokio::sync::Notify;

/// Let the app and the network settle after login before the first check.
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(45);
/// How often the loop looks whether something is due (the app lives in the tray for weeks).
const TICK: Duration = Duration::from_secs(30 * 60);
const CHECK_TIMEOUT: Duration = Duration::from_secs(25);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// An installer that ends this quickly did not install anything (blocked or damaged).
const INSTALLER_GRACE: Duration = Duration::from_millis(1500);
/// Debug builds only check on their own when this env var is set.
const DEV_UPDATER_ENV: &str = "REOPEN_DEV_UPDATER";

/// Payload: [`UpdateStatus`], sent whenever it changes.
pub const EVENT_STATE: &str = "reopen:update-state";
/// Payload: the version. Sent once per release, only while the main window is hidden.
pub const EVENT_FOUND: &str = "reopen:update-found";

/// "Automatic" mode from the settings; off until the service has reported them.
static AUTO_DOWNLOAD: AtomicBool = AtomicBool::new(false);
static WAKE: Notify = Notify::const_new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateError {
    CheckFailed,
    DownloadFailed,
    InstallFailed,
    /// The user answered "No" in the UAC prompt.
    InstallCancelled,
}

/// Everything the UI shows about updates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateStatus {
    /// Version of this running app.
    pub current: String,
    /// The newer version, if one is known.
    pub version: Option<String>,
    /// Its installer is on disk and verified: a click installs at once.
    pub ready: bool,
    pub checking: bool,
    /// Download progress while a download is running.
    pub percent: Option<u8>,
    pub installing: bool,
    /// When GitHub last answered (unix seconds).
    pub last_check: Option<u64>,
    pub error: Option<UpdateError>,
}

#[derive(Default)]
struct Inner {
    saved: Saved,
    update: Option<Update>,
    installer: Option<PathBuf>,
    checking: bool,
    percent: Option<u8>,
    installing: bool,
    error: Option<UpdateError>,
    finished: Option<Finished>,
}

#[derive(Default)]
pub struct UpdateState {
    inner: Mutex<Inner>,
    /// One check and one download at a time; a second caller waits and uses the result.
    check: tokio::sync::Mutex<()>,
    fetch: tokio::sync::Mutex<()>,
}

impl UpdateState {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn current_version(app: &AppHandle) -> String {
    app.package_info().version.to_string()
}

fn state_path(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_data_dir().ok().map(|dir| dir.join("update-state.json"))
}

fn downloads_dir(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_local_data_dir().ok().map(|dir| dir.join("updates"))
}

fn installer_path(app: &AppHandle, update: &Update) -> Option<PathBuf> {
    downloads_dir(app).map(|dir| dir.join(store::installer_file(&update.version, &update.signature)))
}

fn status_of(app: &AppHandle, inner: &Inner) -> UpdateStatus {
    UpdateStatus {
        current: current_version(app),
        version: inner.update.as_ref().map(|u| u.version.clone()),
        ready: inner.installer.is_some(),
        checking: inner.checking,
        percent: inner.percent,
        installing: inner.installing,
        last_check: inner.saved.last_check,
        error: inner.error,
    }
}

/// The only way to modify the state: saves what must survive a restart and tells the UI.
fn change<R>(app: &AppHandle, f: impl FnOnce(&mut Inner) -> R) -> R {
    let state = app.state::<UpdateState>();
    let mut inner = state.lock();
    let (status_before, saved_before) = (status_of(app, &inner), inner.saved.clone());
    let result = f(&mut inner);
    if inner.saved != saved_before {
        if let Some(path) = state_path(app) {
            if let Err(e) = store::save(&path, &inner.saved) {
                tracing::warn!("could not save the update state: {e}");
            }
        }
    }
    let status = status_of(app, &inner);
    drop(inner);
    if status != status_before {
        let _ = app.emit(EVENT_STATE, status);
    }
    result
}

/// Follows the "Updates" setting. Called with every status the service sends.
pub fn sync_mode(update_mode: &str) {
    let auto = update_mode == "auto";
    if AUTO_DOWNLOAD.swap(auto, Ordering::SeqCst) != auto && auto {
        WAKE.notify_one();
    }
}

/// Picks up what the previous run left: how an installation ended and a release it knew about.
/// Quick and offline, so the UI has the answer when it loads.
pub fn init(app: &AppHandle) {
    let Some(path) = state_path(app) else { return };
    // 0.2.0 kept only the time of the check, in another file.
    let _ = std::fs::remove_file(path.with_file_name("last-update-check"));
    let saved = store::load(&path);
    let finished = saved
        .installing
        .as_ref()
        .map(|started| store::outcome(started, &current_version(app)));
    if let Some(done) = &finished {
        tracing::info!("update to {} finished, ok={}", done.version, done.ok);
    }
    // `None` when this version is already as new as the release.
    let update = saved.release.clone().and_then(|raw| {
        let updater = app.updater().ok()?;
        updater.restore_update(raw).ok().flatten()
    });
    change(app, |inner| {
        inner.saved = saved;
        inner.saved.installing = None;
        if update.is_none() {
            inner.saved.release = None;
        }
        inner.update = update;
        inner.finished = finished;
    });
}

pub async fn run_update_loop(app: AppHandle) {
    if cfg!(debug_assertions) && std::env::var_os(DEV_UPDATER_ENV).is_none() {
        return;
    }
    restore_installer(&app).await;
    tokio::time::sleep(FIRST_CHECK_DELAY).await;
    let mut failures = 0u32;
    loop {
        let mut failed = false;
        let last_check = app.state::<UpdateState>().lock().saved.last_check;
        if store::check_due(last_check, now_secs()) {
            failed |= check(&app).await.is_err();
        }
        if AUTO_DOWNLOAD.load(Ordering::SeqCst) && download_pending(&app) {
            failed |= ensure_downloaded(&app).await.is_err();
        }
        failures = if failed { failures + 1 } else { 0 };
        let pause = if failed { store::retry_delay(failures) } else { TICK };
        tokio::select! {
            _ = tokio::time::sleep(pause) => {}
            _ = WAKE.notified() => {}
        }
    }
}

fn download_pending(app: &AppHandle) -> bool {
    let state = app.state::<UpdateState>();
    let inner = state.lock();
    inner.update.is_some() && inner.installer.is_none()
}

/// One check against the release endpoint.
async fn check(app: &AppHandle) -> Result<(), UpdateError> {
    let state = app.state::<UpdateState>();
    let _one = state.check.lock().await;
    change(app, |inner| inner.checking = true);
    let answer = async {
        let updater = app.updater_builder().timeout(CHECK_TIMEOUT).build()?;
        updater.check().await
    }
    .await;
    let found = match answer {
        Ok(found) => found,
        Err(e) => {
            // Offline or GitHub unreachable. A release found earlier stays available.
            tracing::warn!("update check failed: {e}");
            change(app, |inner| {
                inner.checking = false;
                inner.error = Some(UpdateError::CheckFailed);
            });
            return Err(UpdateError::CheckFailed);
        }
    };
    let news = change(app, |inner| {
        inner.checking = false;
        inner.error = None;
        inner.saved.last_check = Some(now_secs());
        let same_file = match (&inner.update, &found) {
            (Some(old), Some(new)) => old.signature == new.signature,
            _ => false,
        };
        if !same_file {
            // A newer release, one published again, or one that was taken back.
            inner.installer = None;
        }
        inner.saved.release = found.as_ref().map(|u| u.raw_json.clone());
        inner.update = found;
        let version = inner.update.as_ref().map(|u| u.version.clone());
        if version.is_some() && inner.saved.announced != version {
            inner.saved.announced = version.clone();
            return version;
        }
        None
    });
    if let Some(version) = news {
        tracing::info!("update available: {version}");
        let window_open = app
            .get_webview_window("main")
            .is_some_and(|w| w.is_visible().unwrap_or(false));
        if !window_open {
            let _ = app.emit_to("main", EVENT_FOUND, version);
        }
    }
    Ok(())
}

async fn is_genuine(update: &Update, path: &Path) -> bool {
    let (update, path) = (update.clone(), path.to_path_buf());
    tauri::async_runtime::spawn_blocking(move || {
        std::fs::read(&path).is_ok_and(|bytes| update.verify(&bytes).is_ok())
    })
    .await
    .unwrap_or(false)
}

/// Deletes downloads of other versions; `keep` is the installer still needed, if any.
fn clean_downloads(app: &AppHandle, keep: Option<&Path>) {
    let Some(entries) = downloads_dir(app).and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if keep.is_some_and(|k| k.parent() == Some(path.as_path())) {
            continue;
        }
        let _ = if path.is_dir() { std::fs::remove_dir_all(path) } else { std::fs::remove_file(path) };
    }
}

/// The installer downloaded before the restart is used again if it is still genuine.
async fn restore_installer(app: &AppHandle) {
    let update = app.state::<UpdateState>().lock().update.clone();
    let path = update.as_ref().and_then(|u| installer_path(app, u));
    clean_downloads(app, path.as_deref());
    if let (Some(update), Some(path)) = (update, path) {
        if path.is_file() && is_genuine(&update, &path).await {
            change(app, |inner| inner.installer = Some(path));
        }
    }
}

/// Returns the known update with its verified installer, downloading it if needed.
async fn ensure_downloaded(app: &AppHandle) -> Result<(Update, PathBuf), UpdateError> {
    let state = app.state::<UpdateState>();
    let _one = state.fetch.lock().await;
    let (update, ready) = {
        let inner = state.lock();
        (inner.update.clone(), inner.installer.clone())
    };
    let update = update.ok_or(UpdateError::DownloadFailed)?;
    // An antivirus may have removed the file in the meantime.
    if let Some(path) = ready.filter(|p| p.is_file()) {
        return Ok((update, path));
    }
    let target = installer_path(app, &update).ok_or(UpdateError::DownloadFailed)?;
    change(app, |inner| {
        inner.installer = None;
        inner.percent = Some(0);
        inner.error = None;
    });
    let result = fetch(app, &update, &target).await;
    change(app, |inner| {
        inner.percent = None;
        match &result {
            // A check may have found yet another release while this one was downloading.
            Ok(()) if inner.update.as_ref().is_some_and(|u| u.signature == update.signature) => {
                inner.installer = Some(target.clone());
            }
            Ok(()) => {}
            Err(_) => inner.error = Some(UpdateError::DownloadFailed),
        }
    });
    match result {
        Ok(()) => Ok((update, target)),
        Err(e) => {
            tracing::warn!("update download failed: {e}");
            Err(UpdateError::DownloadFailed)
        }
    }
}

async fn fetch(app: &AppHandle, update: &Update, target: &Path) -> Result<(), String> {
    clean_downloads(app, Some(target));
    if target.is_file() && is_genuine(update, target).await {
        return Ok(());
    }
    // Certificates of the system too: antiviruses that inspect HTTPS use their own root.
    let client = reqwest::Client::builder()
        .user_agent(concat!("Reopen/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(CONNECT_TIMEOUT)
        .https_only(true)
        .build()
        .map_err(|e| e.to_string())?;
    let part = target.with_extension("part");
    for _ in 0..2 {
        let mut shown = 0u8;
        download_resumable(
            &client,
            update.download_url.as_str(),
            &part,
            &DownloadOptions::default(),
            |now, total| {
                let percent = total
                    .filter(|t| *t > 0)
                    .map_or(0, |t| (now.saturating_mul(100) / t).min(100) as u8);
                if percent != shown {
                    shown = percent;
                    change(app, |inner| inner.percent = Some(percent));
                }
            },
        )
        .await
        .map_err(|e| e.to_string())?;
        if is_genuine(update, &part).await {
            return std::fs::rename(&part, target).map_err(|e| e.to_string());
        }
        // Not our file (a captive portal, a damaged part): start over once.
        let _ = std::fs::remove_file(&part);
    }
    Err("the downloaded file does not match its signature".to_string())
}

enum LaunchError {
    /// The file on disk is not the one that was downloaded.
    Damaged,
    Failed(UpdateError),
}

/// Checks the installer once more and starts it. The file stays open without write sharing from
/// the check until the installer runs, so nothing can swap it before it gets admin rights.
#[cfg(windows)]
fn launch(update: &Update, path: &Path, owner: isize) -> Result<(), LaunchError> {
    use crate::elevate::{self, ElevateError};
    use std::io::Read as _;
    use std::os::windows::fs::OpenOptionsExt as _;
    const FILE_SHARE_READ: u32 = 0x1;

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|_| LaunchError::Damaged)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| LaunchError::Damaged)?;
    update.verify(&bytes).map_err(|_| LaunchError::Damaged)?;
    drop(bytes);

    // /P: progress window only, /UPDATE: keep shortcuts and settings, /R: open the app again.
    let installer = elevate::start(path, "/P /UPDATE /R", owner, true).map_err(|e| {
        LaunchError::Failed(match e {
            ElevateError::Cancelled => UpdateError::InstallCancelled,
            _ => UpdateError::InstallFailed,
        })
    })?;
    if let Some(code) = installer.wait(INSTALLER_GRACE) {
        tracing::warn!("the installer ended at once with code {code}");
        return Err(LaunchError::Failed(UpdateError::InstallFailed));
    }
    Ok(())
}

#[cfg(not(windows))]
fn launch(_update: &Update, _path: &Path, _owner: isize) -> Result<(), LaunchError> {
    let _ = INSTALLER_GRACE;
    Err(LaunchError::Failed(UpdateError::InstallFailed))
}

async fn install(app: &AppHandle) -> Result<(), UpdateError> {
    let owner = crate::main_window_handle(app);
    let mut second_try = false;
    loop {
        let (update, path) = ensure_downloaded(app).await?;
        let started = Installing {
            from: current_version(app),
            to: update.version.clone(),
        };
        change(app, |inner| inner.saved.installing = Some(started));
        let file = path.clone();
        let result = tauri::async_runtime::spawn_blocking(move || launch(&update, &file, owner))
            .await
            .unwrap_or(Err(LaunchError::Failed(UpdateError::InstallFailed)));
        match result {
            Ok(()) => return Ok(()),
            Err(LaunchError::Failed(e)) => return Err(e),
            Err(LaunchError::Damaged) if second_try => return Err(UpdateError::InstallFailed),
            Err(LaunchError::Damaged) => {
                tracing::warn!("the downloaded installer was changed, downloading it again");
                let _ = std::fs::remove_file(&path);
                change(app, |inner| inner.installer = None);
                second_try = true;
            }
        }
    }
}

// ---------------------------------------------------------------------------------- commands

#[tauri::command]
pub fn update_status(app: AppHandle, state: State<'_, UpdateState>) -> UpdateStatus {
    status_of(&app, &state.lock())
}

/// How the installation started before this run ended; answered once.
#[tauri::command]
pub fn update_take_result(state: State<'_, UpdateState>) -> Option<Finished> {
    state.lock().finished.take()
}

/// "Check for updates" in the settings: asks right away, whenever the last check was.
#[tauri::command]
pub async fn update_check(app: AppHandle) -> Result<UpdateStatus, UpdateError> {
    check(&app).await?;
    // Lets the loop download it in the "automatic" mode.
    WAKE.notify_one();
    let state = app.state::<UpdateState>();
    let status = status_of(&app, &state.lock());
    Ok(status)
}

/// Downloads the installer if that has not happened yet, starts it and closes the app. On any
/// failure, a declined UAC prompt included, the app goes on as before.
#[tauri::command]
pub async fn update_install(app: AppHandle) -> Result<(), UpdateError> {
    if change(&app, |inner| std::mem::replace(&mut inner.installing, true)) {
        return Ok(()); // already on it
    }
    match install(&app).await {
        Ok(()) => {
            app.exit(0);
            Ok(())
        }
        Err(e) => {
            change(&app, |inner| {
                inner.installing = false;
                inner.saved.installing = None;
                inner.error = Some(e);
            });
            Err(e)
        }
    }
}
