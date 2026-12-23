//! What the updater remembers between starts of the app (`update-state.json`) and the rules
//! that only depend on it.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// At most one automatic check per day.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Saved {
    /// When GitHub last answered a check (unix seconds).
    pub last_check: Option<u64>,
    /// The newer release found by that check, exactly as `latest.json` described it. Lets the
    /// "Update" button come back after a restart without waiting for the next daily check.
    pub release: Option<serde_json::Value>,
    /// Version the user already got a Windows notification about.
    pub announced: Option<String>,
    /// Written right before the installer starts, so the next start can tell how it ended.
    pub installing: Option<Installing>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Installing {
    pub from: String,
    pub to: String,
}

/// How the last installation ended, shown once after the restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finished {
    pub version: String,
    pub ok: bool,
}

/// A missing or damaged file only means "nothing known yet".
pub fn load(path: &Path) -> Saved {
    std::fs::read(path)
        .ok()
        .and_then(|data| serde_json::from_slice(&data).ok())
        .unwrap_or_default()
}

pub fn save(path: &Path, saved: &Saved) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(saved)?)?;
    std::fs::rename(&tmp, path)
}

/// A check is due when there was none yet, a day has passed, or the clock went backwards.
pub fn check_due(last: Option<u64>, now: u64) -> bool {
    match last {
        None => true,
        Some(last) if last > now => true,
        Some(last) => now - last >= CHECK_INTERVAL.as_secs(),
    }
}

/// Pause after the `failures`-th failed check or download in a row (counted from 1).
pub fn retry_delay(failures: u32) -> Duration {
    const MINUTES: [u64; 4] = [2, 10, 30, 120];
    let i = (failures.max(1) as usize - 1).min(MINUTES.len() - 1);
    Duration::from_secs(MINUTES[i] * 60)
}

/// The app runs again after an installation was started: did it bring the promised version?
pub fn outcome(installing: &Installing, current: &str) -> Finished {
    Finished {
        version: installing.to.clone(),
        // Anything but the old version counts: a newer one may have been installed by hand.
        ok: current != installing.from,
    }
}

/// Place of a downloaded installer: a folder per signature, so that a release published again
/// under the same number is never mixed up with the earlier file. The file itself has the name
/// from the release page, because Windows shows it when it asks for permission.
pub fn installer_file(version: &str, signature: &str) -> PathBuf {
    let clean = |s: &str, max: usize| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            .take(max)
            .collect()
    };
    // The end of the encoded signature differs between files; its beginning is a fixed comment.
    let tail: String = signature.trim().chars().rev().take(40).collect();
    Path::new(&clean(&tail, 16)).join(format!("Reopen_{}_x64-setup.exe", clean(version, 32)))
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

    #[test]
    fn failures_are_retried_soon_and_then_less_often() {
        assert_eq!(retry_delay(1), Duration::from_secs(120));
        assert!(retry_delay(2) > retry_delay(1));
        assert_eq!(retry_delay(4), retry_delay(400));
        assert!(retry_delay(400) < CHECK_INTERVAL);
    }

    #[test]
    fn state_survives_a_restart_and_a_damaged_file() {
        let dir = std::env::temp_dir().join(format!("reopen-upd-{}", std::process::id()));
        let path = dir.join("update-state.json");
        let saved = Saved {
            last_check: Some(42),
            release: Some(serde_json::json!({"version": "9.9.9"})),
            announced: Some("9.9.9".into()),
            installing: Some(Installing { from: "1.0.0".into(), to: "9.9.9".into() }),
        };
        save(&path, &saved).unwrap();
        assert_eq!(load(&path), saved);
        // Fields unknown to this version, or missing ones, do not lose the rest.
        std::fs::write(&path, br#"{"last_check":7,"later":true}"#).unwrap();
        assert_eq!(load(&path), Saved { last_check: Some(7), ..Default::default() });
        std::fs::write(&path, b"{ broken").unwrap();
        assert_eq!(load(&path), Saved::default());
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(load(&path), Saved::default());
    }

    #[test]
    fn the_next_start_knows_whether_the_update_worked() {
        let started = Installing { from: "0.2.0".into(), to: "0.3.0".into() };
        assert_eq!(outcome(&started, "0.3.0"), Finished { version: "0.3.0".into(), ok: true });
        assert_eq!(outcome(&started, "0.2.0"), Finished { version: "0.3.0".into(), ok: false });
        assert!(outcome(&started, "0.3.1").ok);
    }

    #[test]
    fn installers_have_a_plain_name_and_a_folder_per_build() {
        let a = installer_file("0.3.0", "dW50cnVzdGVkAAAA/one+Q==");
        let b = installer_file("0.3.0", "dW50cnVzdGVkAAAA/two+Q==");
        assert_ne!(a.parent(), b.parent());
        assert!(a.ends_with("Reopen_0.3.0_x64-setup.exe"));
        let odd = installer_file(r"..\..\evil", "x/..\\/y").to_string_lossy().into_owned();
        assert_eq!(Path::new(&odd).components().count(), 2, "{odd}");
        assert!(!odd.split(['/', '\\']).any(|part| part == ".."), "{odd}");
    }
}
