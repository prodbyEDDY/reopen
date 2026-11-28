//! Filesystem layout of the service (Section 3.6).
//!
//! * `install_dir` — read-only binaries (`winws2\`, `sing-box\`, `rules\`). In production this is
//!   `%ProgramFiles%\Reopen` (the directory of `reopen-service.exe`); in dev it can be overridden
//!   with `REOPEN_INSTALL_DIR` (e.g. `C:\reopen\resources\bin`).
//! * `data_dir` — state written only by the service (`%ProgramData%\Reopen`, ACL SYSTEM+Admins),
//!   overridable with `REOPEN_DATA_DIR`.

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Paths {
    pub install_dir: PathBuf,
    pub data_dir: PathBuf,
}

impl Paths {
    pub fn detect() -> Self {
        let install_dir = std::env::var_os("REOPEN_INSTALL_DIR")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            })
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\Reopen"));
        let data_dir = std::env::var_os("REOPEN_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::var_os("ProgramData")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
                    .join("Reopen")
            });
        Self {
            install_dir,
            data_dir,
        }
    }

    #[cfg(test)]
    pub fn for_tests(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!("reopen-test-{tag}-{}", std::process::id()));
        Self {
            install_dir: base.join("install"),
            data_dir: base.join("data"),
        }
    }

    pub fn winws2_dir(&self) -> PathBuf {
        self.install_dir.join("winws2")
    }
    pub fn winws2_exe(&self) -> PathBuf {
        self.winws2_dir().join("winws2.exe")
    }
    pub fn singbox_exe(&self) -> PathBuf {
        self.install_dir.join("sing-box").join("sing-box.exe")
    }
    pub fn rules_dir(&self) -> PathBuf {
        self.install_dir.join("rules")
    }
    pub fn hostlists_dir(&self) -> PathBuf {
        self.data_dir.join("hostlists")
    }
    pub fn state_file(&self) -> PathBuf {
        self.data_dir.join("state.json")
    }
    pub fn vault_file(&self) -> PathBuf {
        self.data_dir.join("vault.bin")
    }
    pub fn dns_snapshot_file(&self) -> PathBuf {
        self.data_dir.join("dns-snapshot.json")
    }
    pub fn profiles_file(&self) -> PathBuf {
        self.data_dir.join("profiles.json")
    }
    pub fn singbox_work_dir(&self) -> PathBuf {
        self.data_dir.join("sing-box")
    }
    pub fn singbox_config_file(&self) -> PathBuf {
        self.singbox_work_dir().join("config.json")
    }
    pub fn singbox_probe_config_file(&self) -> PathBuf {
        self.singbox_work_dir().join("probe.json")
    }
    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }
    pub fn owner_sid_file(&self) -> PathBuf {
        self.data_dir.join("owner.sid")
    }
    pub fn diagnostics_dir(&self) -> PathBuf {
        self.data_dir.join("diagnostics")
    }
}
