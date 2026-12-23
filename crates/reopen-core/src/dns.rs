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

/// DNS settings of one adapter as the user had them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterDnsBackup {
    pub name: String,
    /// Interface GUID; empty in snapshots written before version 0.3.
    #[serde(default)]
    pub guid: String,
    pub ipv4_dhcp: bool,
    pub ipv4_servers: Vec<String>,
    pub ipv6_dhcp: bool,
    pub ipv6_servers: Vec<String>,
}

impl AdapterDnsBackup {
    /// Servers to go back to; none = automatic.
    pub fn servers(&self, ipv6: bool) -> &[String] {
        let (dhcp, servers) = if ipv6 {
            (self.ipv6_dhcp, &self.ipv6_servers)
        } else {
            (self.ipv4_dhcp, &self.ipv4_servers)
        };
        if dhcp {
            &[]
        } else {
            servers
        }
    }

    pub fn is_same_adapter(&self, name: &str, guid: &str) -> bool {
        if self.guid.is_empty() || guid.is_empty() {
            self.name == name
        } else {
            self.guid.eq_ignore_ascii_case(guid)
        }
    }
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

impl SystemCommandSpec {
    fn new(program: &str, args: &[&str]) -> Self {
        Self {
            program: program.into(),
            args: args.iter().map(|a| a.to_string()).collect(),
        }
    }
}

pub trait DnsCommandRunner {
    fn run(&self, cmd: &SystemCommandSpec) -> Result<String, DnsError>;
}

/// Atomically writes DNS snapshot to `%ProgramData%\Reopen\dns-snapshot.json` (Section 4).
pub fn save_snapshot(path: &Path, snapshot: &DnsSnapshot) -> Result<(), DnsError> {
    crate::files::write_atomic(path, &serde_json::to_vec_pretty(snapshot)?)?;
    Ok(())
}

pub fn load_snapshot(path: &Path) -> Result<Option<DnsSnapshot>, DnsError> {
    if !path.exists() {
        return Ok(None);
    }
    let data = std::fs::read(path)?;
    Ok(Some(serde_json::from_slice(&data)?))
}

/// `netsh` commands that set the DNS servers of one adapter; no servers = automatic.
pub fn plan_set_dns(adapter: &str, ipv6: bool, servers: &[String]) -> Vec<SystemCommandSpec> {
    let family = if ipv6 { "ipv6" } else { "ipv4" };
    let name = format!("name={adapter}");
    let Some((first, rest)) = servers.split_first() else {
        return vec![SystemCommandSpec::new(
            "netsh",
            &["interface", family, "set", "dnsservers", &name, "source=dhcp"],
        )];
    };
    let mut cmds = vec![SystemCommandSpec::new(
        "netsh",
        &["interface", family, "set", "dnsservers", &name, "static", first, "primary", "validate=no"],
    )];
    for (i, server) in rest.iter().enumerate() {
        let index = format!("index={}", i + 2);
        cmds.push(SystemCommandSpec::new(
            "netsh",
            &["interface", family, "add", "dnsservers", &name, server, &index, "validate=no"],
        ));
    }
    cmds
}

/// Tells Windows 11 to talk to the Safe DNS servers over HTTPS. Windows 10 has no such command.
pub fn plan_doh_templates() -> Vec<SystemCommandSpec> {
    [
        (SAFE_DNS_IPV4[0], "https://cloudflare-dns.com/dns-query"),
        (SAFE_DNS_IPV4[1], "https://dns.google/dns-query"),
        (SAFE_DNS_IPV6[0], "https://cloudflare-dns.com/dns-query"),
        (SAFE_DNS_IPV6[1], "https://dns.google/dns-query"),
    ]
    .iter()
    .map(|(ip, template)| {
        let server = format!("server={ip}");
        let template = format!("dohtemplate={template}");
        SystemCommandSpec::new(
            "netsh",
            &["dns", "add", "encryption", &server, &template, "autoupgrade=yes", "udpfallback=yes"],
        )
    })
    .collect()
}

pub fn flush_dns_cache() -> SystemCommandSpec {
    SystemCommandSpec::new("ipconfig", &["/flushdns"])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(cmds: &[SystemCommandSpec]) -> Vec<String> {
        cmds.iter().map(|c| format!("{} {}", c.program, c.args.join(" "))).collect()
    }

    #[test]
    fn sets_static_and_automatic_servers_for_both_families() {
        let servers = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            text(&plan_set_dns("Wi-Fi 2", false, &servers(&SAFE_DNS_IPV4))),
            [
                "netsh interface ipv4 set dnsservers name=Wi-Fi 2 static 1.1.1.1 primary validate=no",
                "netsh interface ipv4 add dnsservers name=Wi-Fi 2 8.8.8.8 index=2 validate=no",
            ]
        );
        assert_eq!(
            text(&plan_set_dns("Wi-Fi", true, &servers(&SAFE_DNS_IPV6[..1]))),
            ["netsh interface ipv6 set dnsservers name=Wi-Fi static 2606:4700:4700::1111 primary validate=no"]
        );
        assert_eq!(
            text(&plan_set_dns("Wi-Fi", true, &[])),
            ["netsh interface ipv6 set dnsservers name=Wi-Fi source=dhcp"]
        );
        assert_eq!(plan_doh_templates().len(), 4);
    }

    #[test]
    fn snapshots_of_older_versions_are_understood() {
        let old = r#"{"captured_at":"2026-01-01T00:00:00Z","applied_safe_dns":true,"adapters":[
            {"name":"Wi-Fi","ipv4_dhcp":false,"ipv4_servers":["192.0.2.1","192.0.2.2"],"ipv6_dhcp":true,"ipv6_servers":[]}]}"#;
        let dir = std::env::temp_dir().join(format!("reopen-dns-test-{}", std::process::id()));
        let path = dir.join("dns-snapshot.json");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&path, old).unwrap();
        let mut snap = load_snapshot(&path).unwrap().unwrap();
        let a = &snap.adapters[0];
        assert_eq!(a.servers(false), ["192.0.2.1", "192.0.2.2"]);
        assert!(a.servers(true).is_empty());
        assert!(a.is_same_adapter("Wi-Fi", "{X}") && !a.is_same_adapter("Ethernet", "{X}"));

        // With a GUID the adapter is recognised after it was renamed.
        snap.adapters[0].guid = "{ABC}".into();
        save_snapshot(&path, &snap).unwrap();
        let back = load_snapshot(&path).unwrap().unwrap();
        assert_eq!(back, snap);
        assert!(back.adapters[0].is_same_adapter("Home Wi-Fi", "{abc}"));
        assert!(!back.adapters[0].is_same_adapter("Wi-Fi", "{other}"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
