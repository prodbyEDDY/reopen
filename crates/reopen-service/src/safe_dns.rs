//! Safe DNS: puts public resolvers on the connected adapters and gives the user's own back.
//!
//! Two promises:
//! * The user's settings are written to `dns-snapshot.json` before anything is changed, and an
//!   adapter leaves the file only after its settings are back. A crash or a power cut at any
//!   point loses nothing: the next start carries on.
//! * Settings that somebody else changed meanwhile are theirs now and are not overwritten.

use crate::adapters::{self, is_safe_dns, AdapterInfo, IpFamily};
use reopen_core::dns::{
    flush_dns_cache, load_snapshot, plan_doh_templates, plan_set_dns, save_snapshot, AdapterDnsBackup,
    DnsCommandRunner, DnsSnapshot, SAFE_DNS_IPV4, SAFE_DNS_IPV6,
};
use reopen_core::probe::DOH_ENDPOINTS;
use std::path::Path;

/// Access to the DNS settings of adapters; replaced in tests.
pub trait DnsSettings: DnsCommandRunner {
    /// Servers set by hand. `None` = the adapter is gone.
    fn current(&self, guid: &str, family: IpFamily) -> Option<Vec<String>>;
    /// For an adapter that is not connected now: takes effect when it comes back.
    fn store(&self, guid: &str, family: IpFamily, servers: &[String]) -> bool;
    fn guid(&self, name: &str) -> Option<String>;
    fn name(&self, guid: &str) -> Option<String>;
}

impl DnsSettings for crate::netcfg::SystemDnsRunner {
    fn current(&self, guid: &str, family: IpFamily) -> Option<Vec<String>> {
        adapters::registry_dns(guid, family)
    }
    fn store(&self, guid: &str, family: IpFamily, servers: &[String]) -> bool {
        adapters::set_registry_dns(guid, family, servers)
    }
    fn guid(&self, name: &str) -> Option<String> {
        adapters::adapter_guid(name)
    }
    fn name(&self, guid: &str) -> Option<String> {
        adapters::adapter_name(guid)
    }
}

const FAMILIES: [IpFamily; 2] = [IpFamily::V4, IpFamily::V6];

fn set(sys: &impl DnsSettings, adapter: &str, family: IpFamily, servers: &[String]) -> Result<(), String> {
    for cmd in plan_set_dns(adapter, family == IpFamily::V6, servers) {
        sys.run(&cmd).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Adapters that should get Safe DNS now. Those with the right servers are done, and one that is
/// in the snapshot but has other servers was changed by somebody after us.
fn waiting_adapters<'a>(adapters: &'a [AdapterInfo], snapshot: Option<&DnsSnapshot>) -> Vec<&'a AdapterInfo> {
    let known = |a: &AdapterInfo| {
        snapshot.is_some_and(|s| s.adapters.iter().any(|b| b.is_same_adapter(&a.name, &a.guid)))
    };
    adapters
        .iter()
        .filter(|a| !a.uses_safe_dns_v4() && (a.static_v4.is_empty() || !known(a)))
        .collect()
}

/// A damaged file cannot be used, but it must not stop Safe DNS from being set up again.
fn read_snapshot(path: &Path) -> Option<DnsSnapshot> {
    match load_snapshot(path) {
        Ok(snap) => snap.filter(|s| s.applied_safe_dns),
        Err(e) => {
            tracing::error!("DNS snapshot is unreadable: {e}");
            None
        }
    }
}

pub fn is_applied(path: &Path) -> bool {
    read_snapshot(path).is_some()
}

pub fn needs_apply(path: &Path, adapters: &[AdapterInfo]) -> bool {
    !waiting_adapters(adapters, read_snapshot(path).as_ref()).is_empty()
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Applied {
    pub adapters: usize,
    /// Secondary adapters that refused; worth another try later.
    pub failed: usize,
}

/// Sets `servers` (Safe DNS, the best one first) on every connected adapter that does not have
/// them. An error means that the adapter that carries the traffic (the first one) did not get
/// them: the caller restores the snapshot.
pub fn apply(
    path: &Path,
    adapters: &[AdapterInfo],
    servers: &[String],
    sys: &impl DnsSettings,
) -> Result<Applied, String> {
    let old = read_snapshot(path);
    let waiting = waiting_adapters(adapters, old.as_ref());
    if waiting.is_empty() {
        return Ok(Applied::default());
    }
    let mut snapshot = old.unwrap_or_else(|| DnsSnapshot {
        captured_at: chrono::Utc::now(),
        applied_safe_dns: true,
        adapters: Vec::new(),
    });
    for a in &waiting {
        if !snapshot.adapters.iter().any(|b| b.is_same_adapter(&a.name, &a.guid)) {
            snapshot.adapters.push(a.dns_backup());
        }
    }
    save_snapshot(path, &snapshot).map_err(|e| e.to_string())?;

    let v6: Vec<String> = SAFE_DNS_IPV6.iter().map(|s| s.to_string()).collect();
    let mut applied = Applied::default();
    for a in &waiting {
        let kept = || sys.current(&a.guid, IpFamily::V4).is_some_and(|s| is_safe_dns(&s));
        let result = set(sys, &a.name, IpFamily::V4, servers)
            .and_then(|()| kept().then_some(()).ok_or_else(|| "Windows did not keep the servers".into()));
        if let Err(e) = result {
            if a.guid == adapters[0].guid {
                return Err(e);
            }
            tracing::warn!("Safe DNS not set on a secondary adapter: {e}");
            applied.failed += 1;
            continue;
        }
        applied.adapters += 1;
        // The adapter may have IPv6 switched off.
        if let Err(e) = set(sys, &a.name, IpFamily::V6, &v6) {
            tracing::warn!("Safe DNS: IPv6 servers not set: {e}");
        }
    }
    for cmd in plan_doh_templates() {
        // Known already, or Windows 10.
        let _ = sys.run(&cmd);
    }
    let _ = sys.run(&flush_dns_cache());
    Ok(applied)
}

/// `true` = this adapter needs no more work.
fn restore_adapter(backup: &AdapterDnsBackup, sys: &impl DnsSettings) -> bool {
    let guid = if backup.guid.is_empty() {
        sys.guid(&backup.name).unwrap_or_default()
    } else {
        backup.guid.clone()
    };
    if guid.is_empty() {
        return false; // switched off or unplugged: known only by its name, so wait for it
    }
    let name = sys.name(&guid);
    let mut done = true;
    for family in FAMILIES {
        let original = backup.servers(family == IpFamily::V6);
        let is_back = |now: Option<Vec<String>>| now.is_none_or(|now| now == original || !is_safe_dns(&now));
        if is_back(sys.current(&guid, family)) {
            continue; // never changed, or changed by somebody else since
        }
        if let Some(name) = &name {
            if let Err(e) = set(sys, name, family, original) {
                tracing::warn!("DNS restore through netsh failed: {e}");
            }
        }
        if !is_back(sys.current(&guid, family)) {
            done &= sys.store(&guid, family, original);
        }
    }
    done
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub adapters: usize,
    /// Stay in the file for the next try.
    pub failed: usize,
}

/// Gives every adapter in the snapshot the user's own DNS settings back.
pub fn restore(path: &Path, sys: &impl DnsSettings) -> Restored {
    let Some(mut snapshot) = read_snapshot(path) else {
        return Restored::default();
    };
    let total = snapshot.adapters.len();
    // An adapter known only by its name (older versions) that never came back is gone for good.
    let expired = chrono::Utc::now() - snapshot.captured_at > chrono::Duration::days(30);
    snapshot.adapters.retain(|backup| !restore_adapter(backup, sys) && !expired);
    let _ = sys.run(&flush_dns_cache());
    let failed = snapshot.adapters.len();
    if failed == 0 {
        let _ = std::fs::remove_file(path);
    } else {
        tracing::warn!("DNS not restored on {failed} adapter(s); trying again later");
        if let Err(e) = save_snapshot(path, &snapshot) {
            tracing::error!("DNS snapshot not saved: {e}");
        }
    }
    Restored { adapters: total - failed, failed }
}

/// Name with well-known addresses, to see whether a resolver answers and tells the truth.
const REFERENCE_NAME: &str = "dns.google";
const REFERENCE_ADDRESSES: [&str; 2] = ["8.8.8.8", "8.8.4.4"];

/// Does this resolver give a true answer? A login page of a hotel or a broken filter does not.
pub async fn resolver_works(server: std::net::IpAddr) -> bool {
    use crate::dnsprobe::{query_a, DnsAnswer};
    match query_a(server, REFERENCE_NAME, std::time::Duration::from_secs(2)).await {
        Some(DnsAnswer::Addresses(found)) => {
            found.iter().any(|ip| REFERENCE_ADDRESSES.contains(&ip.to_string().as_str()))
        }
        _ => false,
    }
}

async fn works_over_https(client: &reqwest::Client, endpoint: &str) -> bool {
    use reopen_core::probe::{resolve_doh, DohAnswerKind};
    match resolve_doh(client, REFERENCE_NAME, &[&[endpoint]]).await {
        Some(DohAnswerKind::Addresses(found)) => {
            found.iter().any(|ip| REFERENCE_ADDRESSES.contains(&ip.to_string().as_str()))
        }
        _ => false,
    }
}

/// The Safe DNS servers in the order to use them, the working one first. `None` = neither works
/// on this network, so setting them would cut the user off. `doh` is given on Windows 11, which
/// talks to these servers over HTTPS: there a filtered port 53 does not matter.
pub async fn usable_servers(doh: Option<&reqwest::Client>) -> Option<Vec<String>> {
    let ask = |s: &'static str| async move {
        match s.parse() {
            Ok(ip) => resolver_works(ip).await,
            Err(_) => false,
        }
    };
    let [first, second] = SAFE_DNS_IPV4;
    let mut works = tokio::join!(ask(first), ask(second));
    if let (false, false, Some(client)) = (works.0, works.1, doh) {
        let [ep1, ep2] = [DOH_ENDPOINTS[0][0], DOH_ENDPOINTS[0][1]];
        works = tokio::join!(works_over_https(client, ep1), works_over_https(client, ep2));
    }
    match works {
        (true, _) => Some(vec![first.into(), second.into()]),
        (false, true) => Some(vec![second.into(), first.into()]),
        (false, false) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reopen_core::dns::{DnsError, SystemCommandSpec};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    struct FakeAdapter {
        name: String,
        connected: bool,
        v4: Vec<String>,
        v6: Vec<String>,
    }

    /// Adapters (by GUID) with registry values; `netsh` works only for the connected ones.
    #[derive(Default)]
    struct FakeWindows {
        adapters: RefCell<BTreeMap<String, FakeAdapter>>,
        broken_netsh: bool,
    }

    impl FakeWindows {
        fn with(self, guid: &str, name: &str, connected: bool, v4: &[&str]) -> Self {
            let adapter = FakeAdapter {
                name: name.into(),
                connected,
                v4: v4.iter().map(|s| s.to_string()).collect(),
                v6: Vec::new(),
            };
            self.adapters.borrow_mut().insert(guid.into(), adapter);
            self
        }
        fn v4(&self, guid: &str) -> Vec<String> {
            self.current(guid, IpFamily::V4).unwrap()
        }
        fn change(&self, guid: &str, f: impl FnOnce(&mut FakeAdapter)) {
            f(self.adapters.borrow_mut().get_mut(guid).unwrap());
        }
        fn infos(&self) -> Vec<AdapterInfo> {
            self.adapters
                .borrow()
                .iter()
                .filter(|(_, a)| a.connected)
                .map(|(guid, a)| AdapterInfo {
                    name: a.name.clone(),
                    guid: guid.clone(),
                    static_v4: a.v4.clone(),
                    static_v6: a.v6.clone(),
                    ..Default::default()
                })
                .collect()
        }
    }

    impl DnsCommandRunner for FakeWindows {
        fn run(&self, cmd: &SystemCommandSpec) -> Result<String, DnsError> {
            if cmd.args.first().map(String::as_str) != Some("interface") {
                return Ok(String::new());
            }
            let name = cmd.args[4].strip_prefix("name=").unwrap();
            let mut all = self.adapters.borrow_mut();
            let found = all.values_mut().find(|a| a.name == name && a.connected);
            let Some(a) = found.filter(|_| !self.broken_netsh) else {
                return Err(DnsError::CommandFailed("no such interface".into()));
            };
            let list = if cmd.args[1] == "ipv6" { &mut a.v6 } else { &mut a.v4 };
            match (cmd.args[2].as_str(), cmd.args[5].as_str()) {
                ("set", "source=dhcp") => list.clear(),
                ("set", "static") => *list = vec![cmd.args[6].clone()],
                ("add", server) => list.push(server.to_string()),
                other => panic!("unexpected command {other:?}"),
            }
            Ok(String::new())
        }
    }

    impl DnsSettings for FakeWindows {
        fn current(&self, guid: &str, family: IpFamily) -> Option<Vec<String>> {
            let all = self.adapters.borrow();
            let a = all.get(guid)?;
            Some(if family == IpFamily::V6 { a.v6.clone() } else { a.v4.clone() })
        }
        fn store(&self, guid: &str, family: IpFamily, servers: &[String]) -> bool {
            match self.adapters.borrow_mut().get_mut(guid) {
                Some(a) if family == IpFamily::V6 => a.v6 = servers.to_vec(),
                Some(a) => a.v4 = servers.to_vec(),
                None => return false,
            }
            true
        }
        fn guid(&self, name: &str) -> Option<String> {
            let all = self.adapters.borrow();
            all.iter().find(|(_, a)| a.name == name).map(|(g, _)| g.clone())
        }
        fn name(&self, guid: &str) -> Option<String> {
            self.adapters.borrow().get(guid).map(|a| a.name.clone())
        }
    }

    struct TempFile(PathBuf);
    impl TempFile {
        fn new(tag: &str) -> Self {
            Self(std::env::temp_dir().join(format!("reopen-dns-{tag}-{}", std::process::id())).join("dns-snapshot.json"))
        }
    }
    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    fn safe() -> Vec<String> {
        SAFE_DNS_IPV4.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn every_adapter_gets_its_own_settings_back() {
        let file = TempFile::new("roundtrip");
        let win = FakeWindows::default()
            .with("{1}", "Wi-Fi", true, &[])
            .with("{2}", "Ethernet", true, &["192.0.2.1", "192.0.2.2"]);
        assert!(!is_applied(&file.0));
        assert!(needs_apply(&file.0, &win.infos()));
        assert_eq!(apply(&file.0, &win.infos(), &safe(), &win), Ok(Applied { adapters: 2, failed: 0 }));
        assert_eq!((win.v4("{1}"), win.v4("{2}")), (safe(), safe()));
        assert_eq!(win.adapters.borrow()["{1}"].v6, SAFE_DNS_IPV6);

        // Nothing to do the second time, and the originals are not overwritten with ours.
        assert!(is_applied(&file.0) && !needs_apply(&file.0, &win.infos()));
        assert_eq!(apply(&file.0, &win.infos(), &safe(), &win), Ok(Applied::default()));

        assert_eq!(restore(&file.0, &win), Restored { adapters: 2, failed: 0 });
        assert!(win.v4("{1}").is_empty());
        assert_eq!(win.v4("{2}"), ["192.0.2.1", "192.0.2.2"]);
        assert!(win.adapters.borrow()["{1}"].v6.is_empty());
        assert!(!file.0.exists());
    }

    #[test]
    fn an_adapter_that_appears_later_is_added() {
        let file = TempFile::new("later");
        let win = FakeWindows::default().with("{1}", "Wi-Fi", true, &["192.0.2.1"]);
        apply(&file.0, &win.infos(), &safe(), &win).unwrap();
        let win = win.with("{2}", "Ethernet", true, &[]);
        assert_eq!(apply(&file.0, &win.infos(), &safe(), &win), Ok(Applied { adapters: 1, failed: 0 }));
        restore(&file.0, &win);
        assert_eq!(win.v4("{1}"), ["192.0.2.1"]);
        assert!(win.v4("{2}").is_empty());
    }

    #[test]
    fn settings_changed_by_somebody_else_are_left_alone() {
        let file = TempFile::new("foreign");
        let win = FakeWindows::default().with("{1}", "Wi-Fi", true, &[]).with("{2}", "Ethernet", true, &[]);
        apply(&file.0, &win.infos(), &safe(), &win).unwrap();
        win.change("{1}", |a| a.v4 = vec!["198.51.100.53".into()]);
        assert!(!needs_apply(&file.0, &win.infos()));
        // Back to automatic is what Windows does itself when it resets an adapter: set it again.
        win.change("{2}", |a| a.v4.clear());
        assert!(needs_apply(&file.0, &win.infos()));
        assert_eq!(apply(&file.0, &win.infos(), &safe(), &win), Ok(Applied { adapters: 1, failed: 0 }));
        restore(&file.0, &win);
        assert_eq!(win.v4("{1}"), ["198.51.100.53"]);
        assert!(win.v4("{2}").is_empty());
    }

    #[test]
    fn unplugged_and_renamed_adapters_are_restored_too() {
        let file = TempFile::new("unplugged");
        let win = FakeWindows::default()
            .with("{1}", "USB Wi-Fi", true, &["192.0.2.1"])
            .with("{2}", "Ethernet", true, &["192.0.2.2"]);
        apply(&file.0, &win.infos(), &safe(), &win).unwrap();
        win.change("{1}", |a| a.connected = false);
        win.change("{2}", |a| a.name = "Home".into());
        assert_eq!(restore(&file.0, &win), Restored { adapters: 2, failed: 0 });
        assert_eq!((win.v4("{1}"), win.v4("{2}")), (vec!["192.0.2.1".into()], vec!["192.0.2.2".into()]));
    }

    #[test]
    fn a_failed_change_leaves_a_snapshot_to_roll_back_with() {
        let file = TempFile::new("failed");
        let win = FakeWindows { broken_netsh: true, ..Default::default() }.with("{1}", "Wi-Fi", true, &["192.0.2.1"]);
        assert!(apply(&file.0, &win.infos(), &safe(), &win).is_err());
        assert!(is_applied(&file.0));
        assert_eq!(restore(&file.0, &win), Restored { adapters: 1, failed: 0 });
        assert_eq!(win.v4("{1}"), ["192.0.2.1"]);
        assert!(!is_applied(&file.0));
    }

    #[test]
    fn a_secondary_adapter_that_refuses_does_not_spoil_the_rest() {
        let file = TempFile::new("secondary");
        let win = FakeWindows::default().with("{1}", "Wi-Fi", true, &[]).with("{2}", "TAP", true, &[]);
        let infos = win.infos();
        win.change("{2}", |a| a.connected = false); // gone between the look and the change
        assert_eq!(apply(&file.0, &infos, &safe(), &win), Ok(Applied { adapters: 1, failed: 1 }));
        assert_eq!(win.v4("{1}"), safe());
    }

    #[test]
    fn the_users_own_public_resolver_is_not_ours_to_touch() {
        let file = TempFile::new("own");
        let win = FakeWindows::default().with("{1}", "Wi-Fi", true, &["8.8.8.8"]);
        assert!(!needs_apply(&file.0, &win.infos()));
        assert_eq!(apply(&file.0, &win.infos(), &safe(), &win), Ok(Applied::default()));
        assert!(!file.0.exists());
    }

    #[test]
    fn a_damaged_snapshot_does_not_block_anything() {
        let file = TempFile::new("damaged");
        std::fs::create_dir_all(file.0.parent().unwrap()).unwrap();
        std::fs::write(&file.0, b"{\"captured").unwrap();
        let win = FakeWindows::default().with("{1}", "Wi-Fi", true, &[]);
        assert_eq!(restore(&file.0, &win), Restored::default());
        assert_eq!(apply(&file.0, &win.infos(), &safe(), &win), Ok(Applied { adapters: 1, failed: 0 }));
        restore(&file.0, &win);
        assert!(win.v4("{1}").is_empty());
    }
}
