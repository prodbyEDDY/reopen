use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

pub const SAFE_DNS_IPV4: [&str; 2] = ["1.1.1.1", "8.8.8.8"];
pub const SAFE_DNS_IPV6: [&str; 2] = ["2606:4700:4700::1111", "2001:4860:4860::8888"];

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("command execution failed: {0}")]
    CommandFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDnsBackup {
    pub name: String,
    pub ipv4_dhcp: bool,
    pub ipv4_servers: Vec<String>,
    pub ipv6_dhcp: bool,
    pub ipv6_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSnapshot {
    pub captured_at: DateTime<Utc>,
    pub applied_safe_dns: bool,
    pub adapters: Vec<AdapterDnsBackup>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemCommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

pub trait DnsCommandRunner {
    fn run(&self, cmd: &SystemCommandSpec) -> Result<String, DnsError>;
}

/// Atomically writes DNS snapshot to `%ProgramData%\Reopen\dns-snapshot.json` (Section 4).
pub fn save_snapshot(path: &Path, snapshot: &DnsSnapshot) -> Result<(), DnsError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(snapshot)?;
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load_snapshot(path: &Path) -> Result<Option<DnsSnapshot>, DnsError> {
    if !path.exists() {
        return Ok(None);
    }
    let data = std::fs::read(path)?;
    Ok(Some(serde_json::from_slice(&data)?))
}

/// Generates exact IPv4 + IPv6 netsh commands (+ Windows 11 DoH templates when supported)
/// to activate Safe DNS on all active adapters in the snapshot (Section 4).
pub fn plan_apply_safe_dns(snapshot: &DnsSnapshot, enable_win11_doh: bool) -> Vec<SystemCommandSpec> {
    let mut cmds = Vec::new();
    for adapter in &snapshot.adapters {
        // IPv4
        cmds.push(SystemCommandSpec {
            program: "netsh".into(),
            args: vec![
                "interface".into(), "ipv4".into(), "set".into(), "dnsservers".into(),
                format!("name={}", adapter.name), "static".into(),
                SAFE_DNS_IPV4[0].into(), "primary".into(), "validate=no".into(),
            ],
        });
        cmds.push(SystemCommandSpec {
            program: "netsh".into(),
            args: vec![
                "interface".into(), "ipv4".into(), "add".into(), "dnsservers".into(),
                format!("name={}", adapter.name), SAFE_DNS_IPV4[1].into(),
                "index=2".into(), "validate=no".into(),
            ],
        });
        // IPv6 (critical on Windows — Section 0 lesson #2!)
        cmds.push(SystemCommandSpec {
            program: "netsh".into(),
            args: vec![
                "interface".into(), "ipv6".into(), "set".into(), "dnsservers".into(),
                format!("name={}", adapter.name), "static".into(),
                SAFE_DNS_IPV6[0].into(), "primary".into(), "validate=no".into(),
            ],
        });
        cmds.push(SystemCommandSpec {
            program: "netsh".into(),
            args: vec![
                "interface".into(), "ipv6".into(), "add".into(), "dnsservers".into(),
                format!("name={}", adapter.name), SAFE_DNS_IPV6[1].into(),
                "index=2".into(), "validate=no".into(),
            ],
        });
    }

    if enable_win11_doh {
        for (ip, tmpl) in [
            ("1.1.1.1", "https://cloudflare-dns.com/dns-query"),
            ("8.8.8.8", "https://dns.google/dns-query"),
            ("2606:4700:4700::1111", "https://cloudflare-dns.com/dns-query"),
            ("2001:4860:4860::8888", "https://dns.google/dns-query"),
        ] {
            cmds.push(SystemCommandSpec {
                program: "netsh".into(),
                args: vec![
                    "dns".into(), "add".into(), "encryption".into(),
                    format!("server={ip}"), format!("dohtemplate={tmpl}"),
                    "autoupgrade=yes".into(), "udpfallback=yes".into(),
                ],
            });
        }
    }

    cmds.push(SystemCommandSpec {
        program: "ipconfig".into(),
        args: vec!["/flushdns".into()],
    });
    cmds
}

/// Generates exact restoration commands to revert EVERY adapter back to its captured
/// DHCP or static IPv4 & IPv6 DNS servers, followed by DNS cache flush.
pub fn plan_restore_dns(snapshot: &DnsSnapshot) -> Vec<SystemCommandSpec> {
    let mut cmds = Vec::new();
    for adapter in &snapshot.adapters {
        if adapter.ipv4_dhcp || adapter.ipv4_servers.is_empty() {
            cmds.push(SystemCommandSpec {
                program: "netsh".into(),
                args: vec![
                    "interface".into(), "ipv4".into(), "set".into(), "dnsservers".into(),
                    format!("name={}", adapter.name), "source=dhcp".into(),
                ],
            });
        } else {
            cmds.push(SystemCommandSpec {
                program: "netsh".into(),
                args: vec![
                    "interface".into(), "ipv4".into(), "set".into(), "dnsservers".into(),
                    format!("name={}", adapter.name), "static".into(),
                    adapter.ipv4_servers[0].clone(), "primary".into(), "validate=no".into(),
                ],
            });
            for (i, srv) in adapter.ipv4_servers.iter().enumerate().skip(1) {
                cmds.push(SystemCommandSpec {
                    program: "netsh".into(),
                    args: vec![
                        "interface".into(), "ipv4".into(), "add".into(), "dnsservers".into(),
                        format!("name={}", adapter.name), srv.clone(),
                        format!("index={}", i + 1), "validate=no".into(),
                    ],
                });
            }
        }

        if adapter.ipv6_dhcp || adapter.ipv6_servers.is_empty() {
            cmds.push(SystemCommandSpec {
                program: "netsh".into(),
                args: vec![
                    "interface".into(), "ipv6".into(), "set".into(), "dnsservers".into(),
                    format!("name={}", adapter.name), "source=dhcp".into(),
                ],
            });
        } else {
            cmds.push(SystemCommandSpec {
                program: "netsh".into(),
                args: vec![
                    "interface".into(), "ipv6".into(), "set".into(), "dnsservers".into(),
                    format!("name={}", adapter.name), "static".into(),
                    adapter.ipv6_servers[0].clone(), "primary".into(), "validate=no".into(),
                ],
            });
            for (i, srv) in adapter.ipv6_servers.iter().enumerate().skip(1) {
                cmds.push(SystemCommandSpec {
                    program: "netsh".into(),
                    args: vec![
                        "interface".into(), "ipv6".into(), "add".into(), "dnsservers".into(),
                        format!("name={}", adapter.name), srv.clone(),
                        format!("index={}", i + 1), "validate=no".into(),
                    ],
                });
            }
        }
    }

    cmds.push(SystemCommandSpec {
        program: "ipconfig".into(),
        args: vec!["/flushdns".into()],
    });
    cmds
}

/// Restores stale DNS snapshot if `ReopenService` crashed previously while Safe DNS was active.
pub fn recover_stale_dns_if_needed<R: DnsCommandRunner>(
    snapshot_path: &Path,
    runner: &R,
) -> Result<bool, DnsError> {
    if let Some(snap) = load_snapshot(snapshot_path)? {
        if snap.applied_safe_dns {
            for cmd in plan_restore_dns(&snap) {
                runner.run(&cmd)?;
            }
            let _ = std::fs::remove_file(snapshot_path);
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockRunner {
        ran: Mutex<Vec<SystemCommandSpec>>,
    }

    impl DnsCommandRunner for MockRunner {
        fn run(&self, cmd: &SystemCommandSpec) -> Result<String, DnsError> {
            self.ran.lock().unwrap().push(cmd.clone());
            Ok(String::new())
        }
    }

    #[test]
    fn apply_sets_both_ipv4_and_ipv6_plus_doh_and_flushes() {
        let snap = DnsSnapshot {
            captured_at: Utc::now(),
            applied_safe_dns: false,
            adapters: vec![AdapterDnsBackup {
                name: "Wi-Fi".into(),
                ipv4_dhcp: true,
                ipv4_servers: vec![],
                ipv6_dhcp: true,
                ipv6_servers: vec![],
            }],
        };
        let cmds = plan_apply_safe_dns(&snap, true);
        assert!(cmds.iter().any(|c| c.args.contains(&"ipv4".to_string()) && c.args.contains(&"1.1.1.1".to_string())));
        assert!(cmds.iter().any(|c| c.args.contains(&"ipv6".to_string()) && c.args.contains(&"2606:4700:4700::1111".to_string())));
        assert!(cmds.iter().any(|c| c.args.contains(&"encryption".to_string())));
        assert_eq!(cmds.last().unwrap().program, "ipconfig");
    }

    #[test]
    fn crash_recovery_restores_static_and_dhcp_snapshot_and_cleans_file() {
        let dir = std::env::temp_dir().join(format!("reopen-dns-test-{}", std::process::id()));
        let snap_path = dir.join("dns-snapshot.json");
        let snap = DnsSnapshot {
            captured_at: Utc::now(),
            applied_safe_dns: true,
            adapters: vec![AdapterDnsBackup {
                name: "Wi-Fi".into(),
                ipv4_dhcp: false,
                ipv4_servers: vec!["192.168.1.1".into(), "192.168.1.2".into()],
                ipv6_dhcp: true,
                ipv6_servers: vec![],
            }],
        };
        save_snapshot(&snap_path, &snap).unwrap();

        let runner = MockRunner { ran: Mutex::new(Vec::new()) };
        let recovered = recover_stale_dns_if_needed(&snap_path, &runner).unwrap();
        assert!(recovered);
        assert!(!snap_path.exists());
        let ran = runner.ran.lock().unwrap();
        assert!(ran.iter().any(|c| c.args.contains(&"192.168.1.1".to_string())));
        assert!(ran.iter().any(|c| c.args.contains(&"ipv6".to_string()) && c.args.contains(&"source=dhcp".to_string())));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
