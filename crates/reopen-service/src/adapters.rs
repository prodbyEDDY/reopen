//! What the PC's network looks like right now: active adapters, gateways, DNS servers and change
//! notifications. Everything is read through Win32 (IP Helper, registry) without starting a
//! process, so a look at the network takes milliseconds and cannot hang.

use reopen_core::dns::{AdapterDnsBackup, SAFE_DNS_IPV4, SAFE_DNS_IPV6};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tokio::sync::Notify;

/// A connected adapter that has a default route. Our own TUN is never listed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdapterInfo {
    /// Alias, as `netsh` expects it.
    pub name: String,
    pub desc: String,
    pub index: u32,
    /// Interface GUID with braces: the key of the adapter's DNS settings in the registry.
    pub guid: String,
    /// DNS servers set by hand (or by us); empty = automatic.
    pub static_v4: Vec<String>,
    pub static_v6: Vec<String>,
    /// DNS servers handed out by the router / ISP.
    pub dhcp_v4: Vec<IpAddr>,
    /// First IPv4 address (used to send checks outside our own TUN).
    pub ip4: Option<Ipv4Addr>,
    /// Next hop of the default route; `0.0.0.0` = the link itself (PPPoE and the like).
    pub gateway: Option<IpAddr>,
    /// Ethernet and Wi-Fi reach the gateway by its MAC address; PPP and mobile modems have none.
    pub has_mac: bool,
    /// Tunnel of another VPN program (WireGuard, WARP, ...): not a network of its own.
    pub tunnel: bool,
    pub metric: u32,
}

impl AdapterInfo {
    /// The resolvers the ISP/router actually gave this adapter (static ones win).
    pub fn isp_resolvers_v4(&self) -> Vec<IpAddr> {
        if self.static_v4.is_empty() {
            self.dhcp_v4.clone()
        } else {
            self.static_v4.iter().filter_map(|s| s.parse().ok()).collect()
        }
    }

    pub fn uses_safe_dns_v4(&self) -> bool {
        is_safe_dns(&self.static_v4)
    }

    pub fn dns_backup(&self) -> AdapterDnsBackup {
        AdapterDnsBackup {
            name: self.name.clone(),
            guid: self.guid.clone(),
            ipv4_dhcp: self.static_v4.is_empty(),
            ipv4_servers: self.static_v4.clone(),
            ipv6_dhcp: self.static_v6.is_empty(),
            ipv6_servers: self.static_v6.clone(),
        }
    }
}

/// Are these exactly the servers that Safe DNS sets (in any order)?
pub fn is_safe_dns(servers: &[String]) -> bool {
    !servers.is_empty()
        && servers
            .iter()
            .all(|s| SAFE_DNS_IPV4.contains(&s.as_str()) || SAFE_DNS_IPV6.contains(&s.as_str()))
}

fn split_servers(raw: &str) -> Vec<String> {
    raw.split([',', ' ', ';'])
        .map(str::trim)
        .filter(|s| s.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect()
}

fn is_own_tunnel(name: &str, desc: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == reopen_core::singbox::TUN_INTERFACE_NAME.to_ascii_lowercase()
        || desc.to_ascii_lowercase().contains("wintun") && name.contains("reopen")
}

/// Order: real networks before tunnels, a router before a bare link, then the route metric,
/// so the first adapter is the one that carries the traffic.
fn sort_adapters(list: &mut [AdapterInfo]) {
    list.sort_by_key(|a| {
        let on_link = a.gateway.map(|g| g.is_unspecified()).unwrap_or(true);
        (a.tunnel, on_link, a.metric, a.index)
    });
}

/// What identifies the network the PC is connected to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkKey {
    /// MAC address of the router, or the next hop when the link has no MAC addresses.
    Known(String),
    /// The router has not answered yet (woke up, cable just plugged in): ask again soon.
    Pending,
    Offline,
}

/// `mac_of` asks the gateway of an adapter for its MAC address.
fn network_key_with(adapters: &[AdapterInfo], mac_of: impl Fn(&AdapterInfo) -> Option<String>) -> NetworkKey {
    let Some(primary) = adapters.first() else { return NetworkKey::Offline };
    let gateway = primary.gateway.map(|g| g.to_string()).unwrap_or_default();
    let on_link = primary.gateway.map(|g| g.is_unspecified()).unwrap_or(true);
    if on_link || !primary.has_mac {
        return NetworkKey::Known(gateway);
    }
    match mac_of(primary) {
        Some(mac) => NetworkKey::Known(mac),
        None => NetworkKey::Pending,
    }
}

/// Identifies the current network. May block for a few seconds when the router does not answer.
pub fn network_key(adapters: &[AdapterInfo]) -> NetworkKey {
    network_key_with(adapters, sys::gateway_mac)
}

/// Lists connected adapters with a default route, the one that carries the traffic first.
pub fn list_active_adapters() -> Result<Vec<AdapterInfo>, String> {
    let mut list = sys::adapters_with_default_route()?;
    list.retain(|a| !is_own_tunnel(&a.name, &a.desc));
    if list.iter().any(|a| !a.tunnel) {
        list.retain(|a| !a.tunnel);
    }
    sort_adapters(&mut list);
    Ok(list)
}

/// Lower-cased "name|description" of every adapter that is up (our own TUN excluded).
pub fn up_adapter_labels() -> Vec<String> {
    sys::up_adapters()
        .into_iter()
        .filter(|(name, desc)| !is_own_tunnel(name, desc))
        .map(|(name, desc)| format!("{name}|{desc}").to_lowercase())
        .collect()
}

pub use sys::{
    adapter_guid, adapter_name, interface_index, registry_dns, set_registry_dns, system_locale,
    windows_build, NetworkWatch,
};

/// Wakes `changed` after every change of addresses or routes (Wi-Fi joined, cable plugged in,
/// VPN connected). `None` if Windows refused: the periodic check still finds changes.
pub fn watch_network(changed: Arc<Notify>) -> Option<NetworkWatch> {
    NetworkWatch::start(changed)
}

/// Which DNS setting of an adapter: IPv4 or IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

#[cfg(windows)]
mod sys {
    use super::{split_servers, AdapterInfo, IpFamily};
    use std::ffi::c_void;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::{null, null_mut};
    use std::sync::Arc;
    use tokio::sync::Notify;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::Globalization::{GetSystemDefaultUILanguage, LCIDToLocaleName};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToIndex, FreeMibTable,
        GetAdaptersAddresses, GetIpForwardTable2, GetIpNetEntry2, NotifyRouteChange2,
        NotifyUnicastIpAddressChange, ResolveIpNetEntry2, GAA_FLAG_SKIP_ANYCAST,
        GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
        IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
        MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPNET_ROW2, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
    use windows_sys::Win32::Networking::WinSock::{
        NlnsIncomplete, NlnsUnreachable, AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN,
        SOCKADDR_IN6, SOCKADDR_INET,
    };
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, RegSetKeyValueW, HKEY_LOCAL_MACHINE, REG_SZ, RRF_RT_REG_SZ,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe fn from_wide(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }

    unsafe fn from_ansi(p: *const u8) -> String {
        if p.is_null() {
            return String::new();
        }
        std::ffi::CStr::from_ptr(p.cast()).to_string_lossy().into_owned()
    }

    unsafe fn ip_of(sa: *const SOCKADDR) -> Option<IpAddr> {
        if sa.is_null() {
            return None;
        }
        match (*sa).sa_family {
            AF_INET => {
                let v4 = &*sa.cast::<SOCKADDR_IN>();
                Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr))))
            }
            AF_INET6 => {
                let v6 = &*sa.cast::<SOCKADDR_IN6>();
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }

    fn ip_of_inet(sa: &SOCKADDR_INET) -> Option<IpAddr> {
        unsafe { ip_of((sa as *const SOCKADDR_INET).cast()) }
    }

    fn to_inet(ip: IpAddr) -> SOCKADDR_INET {
        let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
        match ip {
            IpAddr::V4(v4) => {
                sa.Ipv4.sin_family = AF_INET;
                sa.Ipv4.sin_addr.S_un.S_addr = u32::from(v4).to_be();
            }
            IpAddr::V6(v6) => {
                sa.Ipv6.sin6_family = AF_INET6;
                sa.Ipv6.sin6_addr.u.Byte = v6.octets();
            }
        }
        sa
    }

    /// Result of `GetAdaptersAddresses`: a linked list inside one buffer.
    struct AdapterTable(Vec<u64>);

    impl AdapterTable {
        fn read() -> Result<Self, String> {
            let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
            let mut len: u32 = 32 * 1024;
            for _ in 0..6 {
                let mut buf = vec![0u64; (len as usize).div_ceil(8)];
                len = (buf.len() * 8) as u32;
                let rc = unsafe {
                    GetAdaptersAddresses(AF_UNSPEC as u32, flags, null(), buf.as_mut_ptr().cast(), &mut len)
                };
                match rc {
                    ERROR_SUCCESS => return Ok(Self(buf)),
                    ERROR_NO_DATA => return Ok(Self(Vec::new())),
                    // `len` holds the size needed; leave room for an adapter that appears meanwhile.
                    ERROR_BUFFER_OVERFLOW => len += 4096,
                    e => return Err(format!("GetAdaptersAddresses: error {e}")),
                }
            }
            Err("GetAdaptersAddresses: the list keeps growing".into())
        }

        fn iter(&self) -> impl Iterator<Item = &IP_ADAPTER_ADDRESSES_LH> {
            let mut next: *const IP_ADAPTER_ADDRESSES_LH =
                if self.0.is_empty() { null() } else { self.0.as_ptr().cast() };
            std::iter::from_fn(move || {
                let a = unsafe { next.as_ref() }?;
                next = a.Next;
                Some(a)
            })
        }
    }

    struct DefaultRoute {
        luid: u64,
        next_hop: IpAddr,
        metric: u32,
    }

    fn default_routes() -> Result<Vec<DefaultRoute>, String> {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
        let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
        if rc != ERROR_SUCCESS || table.is_null() {
            return Err(format!("GetIpForwardTable2: error {rc}"));
        }
        let rows = unsafe {
            let first = std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>();
            std::slice::from_raw_parts(first, (*table).NumEntries as usize)
        };
        let routes = rows
            .iter()
            .filter(|r| r.DestinationPrefix.PrefixLength == 0)
            .filter_map(|r| {
                Some(DefaultRoute {
                    luid: unsafe { r.InterfaceLuid.Value },
                    next_hop: ip_of_inet(&r.NextHop)?,
                    metric: r.Metric,
                })
            })
            .collect();
        unsafe { FreeMibTable(table.cast()) };
        Ok(routes)
    }

    pub fn adapters_with_default_route() -> Result<Vec<AdapterInfo>, String> {
        let table = AdapterTable::read()?;
        let routes = default_routes()?;
        let mut out = Vec::new();
        for a in table.iter() {
            if a.OperStatus != IfOperStatusUp || a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
                continue;
            }
            let luid = unsafe { a.Luid.Value };
            let route = |v4: bool| {
                routes
                    .iter()
                    .filter(|r| r.luid == luid && r.next_hop.is_ipv4() == v4)
                    .min_by_key(|r| r.metric)
            };
            let (route, link_metric) = match (route(true), route(false)) {
                (Some(r), _) => (r, a.Ipv4Metric),
                (None, Some(r)) => (r, a.Ipv6Metric),
                (None, None) => continue,
            };
            let mut ip4 = None;
            let mut addr = a.FirstUnicastAddress;
            while let Some(u) = unsafe { addr.as_ref() } {
                if let Some(IpAddr::V4(v4)) = unsafe { ip_of(u.Address.lpSockaddr) } {
                    ip4 = Some(v4);
                    break;
                }
                addr = u.Next;
            }
            let v4_index = unsafe { a.Anonymous1.Anonymous.IfIndex };
            let guid = unsafe { from_ansi(a.AdapterName) };
            out.push(AdapterInfo {
                name: unsafe { from_wide(a.FriendlyName) },
                desc: unsafe { from_wide(a.Description) },
                index: if v4_index != 0 { v4_index } else { a.Ipv6IfIndex },
                static_v4: registry_dns(&guid, IpFamily::V4).unwrap_or_default(),
                static_v6: registry_dns(&guid, IpFamily::V6).unwrap_or_default(),
                dhcp_v4: read_dns_value(&guid, IpFamily::V4, "DhcpNameServer")
                    .map(|raw| split_servers(&raw))
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .collect(),
                guid,
                ip4,
                gateway: Some(route.next_hop),
                has_mac: matches!(a.IfType, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211),
                tunnel: matches!(a.IfType, IF_TYPE_PROP_VIRTUAL | IF_TYPE_TUNNEL),
                metric: route.metric.saturating_add(link_metric),
            });
        }
        Ok(out)
    }

    /// (name, description) of every adapter that is up.
    pub fn up_adapters() -> Vec<(String, String)> {
        let Ok(table) = AdapterTable::read() else { return Vec::new() };
        table
            .iter()
            .filter(|a| a.OperStatus == IfOperStatusUp && a.IfType != IF_TYPE_SOFTWARE_LOOPBACK)
            .map(|a| unsafe { (from_wide(a.FriendlyName), from_wide(a.Description)) })
            .collect()
    }

    /// GUID of an adapter by its name, connected or not.
    pub fn adapter_guid(name: &str) -> Option<String> {
        let table = AdapterTable::read().ok()?;
        let found = table.iter().find(|a| unsafe { from_wide(a.FriendlyName) } == name)?;
        Some(unsafe { from_ansi(found.AdapterName) })
    }

    /// Present name of an adapter (the user can rename it), connected or not.
    pub fn adapter_name(guid: &str) -> Option<String> {
        let table = AdapterTable::read().ok()?;
        let found =
            table.iter().find(|a| unsafe { from_ansi(a.AdapterName) }.eq_ignore_ascii_case(guid))?;
        Some(unsafe { from_wide(found.FriendlyName) })
    }

    fn dns_key(guid: &str, family: IpFamily) -> Option<String> {
        let inner = guid.strip_prefix('{')?.strip_suffix('}')?;
        if inner.len() != 36 || !inner.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return None;
        }
        let stack = match family {
            IpFamily::V4 => "Tcpip",
            IpFamily::V6 => "Tcpip6",
        };
        Some(format!(r"SYSTEM\CurrentControlSet\Services\{stack}\Parameters\Interfaces\{guid}"))
    }

    fn read_dns_value(guid: &str, family: IpFamily, value: &str) -> Option<String> {
        read_registry_text(&dns_key(guid, family)?, value)
    }

    /// `None` = no such key or value.
    fn read_registry_text(key: &str, value: &str) -> Option<String> {
        let key = to_wide(key);
        let value = to_wide(value);
        let mut buf = [0u16; 1024];
        let mut len = std::mem::size_of_val(&buf) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        let chars = (len as usize / 2).min(buf.len());
        Some(String::from_utf16_lossy(&buf[..chars]).trim_end_matches('\0').to_string())
    }

    /// DNS servers set by hand on an adapter, connected or not. `None` = the adapter is gone or
    /// never had any set.
    pub fn registry_dns(guid: &str, family: IpFamily) -> Option<Vec<String>> {
        read_dns_value(guid, family, "NameServer").map(|raw| split_servers(&raw))
    }

    /// Writes the DNS servers of an adapter that is not connected now (`netsh` refuses those):
    /// Windows reads them when the adapter comes back. An empty list = automatic.
    pub fn set_registry_dns(guid: &str, family: IpFamily, servers: &[String]) -> bool {
        // Only an existing setting is changed: no keys for adapters that are gone.
        if read_dns_value(guid, family, "NameServer").is_none() {
            return false;
        }
        let Some(key) = dns_key(guid, family) else { return false };
        let key = to_wide(&key);
        let value = to_wide("NameServer");
        let data = to_wide(&servers.join(","));
        let rc = unsafe {
            RegSetKeyValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                value.as_ptr(),
                REG_SZ,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            )
        };
        rc == ERROR_SUCCESS
    }

    /// MAC address of the adapter's gateway as `AA-BB-CC-DD-EE-FF`.
    pub fn gateway_mac(a: &AdapterInfo) -> Option<String> {
        let gateway = a.gateway?;
        let new_row = || {
            let mut row: MIB_IPNET_ROW2 = unsafe { std::mem::zeroed() };
            row.InterfaceIndex = a.index;
            row.Address = to_inet(gateway);
            row
        };
        let mac = |row: &MIB_IPNET_ROW2| {
            let len = (row.PhysicalAddressLength as usize).min(row.PhysicalAddress.len());
            let bytes = &row.PhysicalAddress[..len];
            bytes.iter().any(|b| *b != 0).then(|| {
                bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join("-")
            })
        };
        let mut row = new_row();
        if unsafe { GetIpNetEntry2(&mut row) } == ERROR_SUCCESS
            && row.State != NlnsUnreachable
            && row.State != NlnsIncomplete
        {
            if let Some(m) = mac(&row) {
                return Some(m);
            }
        }
        let mut row = new_row();
        if unsafe { ResolveIpNetEntry2(&mut row, null()) } == ERROR_SUCCESS {
            return mac(&row);
        }
        None
    }

    pub fn interface_index(alias: &str) -> Option<u32> {
        let wide = to_wide(alias);
        let mut luid: NET_LUID_LH = unsafe { std::mem::zeroed() };
        if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } != ERROR_SUCCESS {
            return None;
        }
        let mut index: u32 = 0;
        if unsafe { ConvertInterfaceLuidToIndex(&luid, &mut index) } != ERROR_SUCCESS {
            return None;
        }
        (index != 0).then_some(index)
    }

    /// 22000 and up is Windows 11.
    pub fn windows_build() -> u32 {
        read_registry_text(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber")
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    /// Language Windows was installed in (e.g. `ru-RU`, `vi-VN`): last-resort country hint.
    pub fn system_locale() -> Option<String> {
        let mut buf = [0u16; 85];
        let len = unsafe {
            LCIDToLocaleName(GetSystemDefaultUILanguage() as u32, buf.as_mut_ptr(), buf.len() as i32, 0)
        };
        (len > 1).then(|| String::from_utf16_lossy(&buf[..len as usize - 1]))
    }

    /// Subscription to address and route changes; ends when dropped.
    pub struct NetworkWatch {
        handles: Vec<HANDLE>,
        changed: *const Notify,
    }

    // The handles belong to the process, not to a thread, and `Notify` is `Send + Sync`.
    unsafe impl Send for NetworkWatch {}
    unsafe impl Sync for NetworkWatch {}

    unsafe extern "system" fn address_changed(
        changed: *const c_void,
        _row: *const MIB_UNICASTIPADDRESS_ROW,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        (*changed.cast::<Notify>()).notify_one();
    }

    unsafe extern "system" fn route_changed(
        changed: *const c_void,
        row: *const MIB_IPFORWARD_ROW2,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        // Only default routes matter; every address brings a handful of other ones.
        if row.as_ref().map(|r| r.DestinationPrefix.PrefixLength == 0).unwrap_or(true) {
            (*changed.cast::<Notify>()).notify_one();
        }
    }

    impl NetworkWatch {
        pub(super) fn start(changed: Arc<Notify>) -> Option<Self> {
            let mut watch = Self { handles: Vec::new(), changed: Arc::into_raw(changed) };
            let ctx = watch.changed.cast::<c_void>();
            let mut handle: HANDLE = null_mut();
            let rc = unsafe {
                NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address_changed), ctx, 0, &mut handle)
            };
            if rc == ERROR_SUCCESS {
                watch.handles.push(handle);
            }
            let mut handle: HANDLE = null_mut();
            let rc = unsafe { NotifyRouteChange2(AF_UNSPEC, Some(route_changed), ctx, 0, &mut handle) };
            if rc == ERROR_SUCCESS {
                watch.handles.push(handle);
            }
            (!watch.handles.is_empty()).then_some(watch)
        }
    }

    impl Drop for NetworkWatch {
        fn drop(&mut self) {
            for h in self.handles.drain(..) {
                // Returns after running callbacks have finished, so `changed` is free afterwards.
                unsafe { CancelMibChangeNotify2(h) };
            }
            drop(unsafe { Arc::from_raw(self.changed) });
        }
    }
}

#[cfg(not(windows))]
mod sys {
    use super::{AdapterInfo, IpFamily};
    use std::sync::Arc;
    use tokio::sync::Notify;

    pub fn adapters_with_default_route() -> Result<Vec<AdapterInfo>, String> {
        Ok(Vec::new())
    }
    pub fn up_adapters() -> Vec<(String, String)> {
        Vec::new()
    }
    pub fn adapter_guid(_name: &str) -> Option<String> {
        None
    }
    pub fn adapter_name(_guid: &str) -> Option<String> {
        None
    }
    pub fn windows_build() -> u32 {
        0
    }
    pub fn registry_dns(_guid: &str, _family: IpFamily) -> Option<Vec<String>> {
        None
    }
    pub fn set_registry_dns(_guid: &str, _family: IpFamily, _servers: &[String]) -> bool {
        false
    }
    pub fn gateway_mac(_a: &AdapterInfo) -> Option<String> {
        None
    }
    pub fn interface_index(_alias: &str) -> Option<u32> {
        None
    }
    pub fn system_locale() -> Option<String> {
        None
    }
    pub struct NetworkWatch;
    impl NetworkWatch {
        pub(super) fn start(_changed: Arc<Notify>) -> Option<Self> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, gateway: &str, metric: u32) -> AdapterInfo {
        AdapterInfo {
            name: name.into(),
            gateway: gateway.parse().ok(),
            has_mac: true,
            metric,
            ..Default::default()
        }
    }

    #[test]
    fn dns_servers_are_split_and_checked() {
        assert_eq!(split_servers("192.0.2.1,198.51.100.2"), vec!["192.0.2.1", "198.51.100.2"]);
        assert_eq!(split_servers("192.0.2.1 198.51.100.2"), vec!["192.0.2.1", "198.51.100.2"]);
        assert!(split_servers("").is_empty());
        assert!(split_servers("not-an-address").is_empty());
    }

    #[test]
    fn static_dns_wins_over_the_routers() {
        let mut a = adapter("Wi-Fi", "192.0.2.1", 25);
        a.dhcp_v4 = vec!["192.0.2.1".parse().unwrap()];
        assert_eq!(a.isp_resolvers_v4(), vec!["192.0.2.1".parse::<IpAddr>().unwrap()]);
        let backup = a.dns_backup();
        assert!(backup.ipv4_dhcp && backup.ipv6_dhcp);
        a.static_v4 = vec!["198.51.100.53".into()];
        assert_eq!(a.isp_resolvers_v4(), vec!["198.51.100.53".parse::<IpAddr>().unwrap()]);
        assert!(!a.dns_backup().ipv4_dhcp);
        assert!(!a.uses_safe_dns_v4());
        a.static_v4 = vec!["8.8.8.8".into(), "1.1.1.1".into()];
        assert!(a.uses_safe_dns_v4());
    }

    #[test]
    fn the_adapter_that_carries_the_traffic_comes_first() {
        let mut vpn = adapter("Other VPN", "0.0.0.0", 1);
        vpn.tunnel = true;
        let mut list = vec![
            vpn,
            adapter("Hamachi", "198.51.100.1", 9256),
            adapter("PPPoE", "0.0.0.0", 5),
            adapter("Wi-Fi", "192.0.2.1", 45),
            adapter("Ethernet", "192.0.2.1", 25),
        ];
        sort_adapters(&mut list);
        let names: Vec<&str> = list.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["Ethernet", "Wi-Fi", "Hamachi", "PPPoE", "Other VPN"]);
    }

    #[test]
    fn network_is_identified_by_the_router() {
        let mac = |_: &AdapterInfo| Some("AA-BB-CC-DD-EE-FF".to_string());
        let silent = |_: &AdapterInfo| None;
        let lan = [adapter("Ethernet", "192.0.2.1", 25)];
        assert_eq!(network_key_with(&[], mac), NetworkKey::Offline);
        assert_eq!(network_key_with(&lan, mac), NetworkKey::Known("AA-BB-CC-DD-EE-FF".into()));
        // No answer yet: not a different network.
        assert_eq!(network_key_with(&lan, silent), NetworkKey::Pending);
        // PPPoE and mobile modems have no MAC address to ask for.
        let ppp = [adapter("PPPoE", "0.0.0.0", 5)];
        assert_eq!(network_key_with(&ppp, silent), NetworkKey::Known("0.0.0.0".into()));
        let mut modem = adapter("Cellular", "192.0.2.9", 5);
        modem.has_mac = false;
        assert_eq!(network_key_with(&[modem], silent), NetworkKey::Known("192.0.2.9".into()));
    }

    #[test]
    fn own_tunnel_is_recognised() {
        let own = reopen_core::singbox::TUN_INTERFACE_NAME;
        assert!(is_own_tunnel(own, "sing-tun Tunnel"));
        assert!(is_own_tunnel(&own.to_uppercase(), ""));
        assert!(!is_own_tunnel("Wi-Fi", "Intel(R) Wi-Fi 6"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_answers_every_question_about_the_network() {
        let started = std::time::Instant::now();
        for a in list_active_adapters().expect("adapter list") {
            assert!(!a.name.is_empty() && a.guid.starts_with('{') && a.index != 0, "{a:?}");
            assert_eq!(adapter_guid(&a.name).as_deref(), Some(a.guid.as_str()));
            assert_eq!(adapter_name(&a.guid.to_lowercase()).as_deref(), Some(a.name.as_str()));
        }
        assert!(windows_build() >= 10_000);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let locale = system_locale().expect("locale");
        assert!(locale.contains('-'), "{locale}");
        assert_eq!(interface_index("ReopenTun-does-not-exist-42"), None);
        assert_eq!(adapter_guid("ReopenTun-does-not-exist-42"), None);
        let gone = "{00000000-0000-0000-0000-000000000000}";
        assert_eq!(registry_dns(gone, IpFamily::V4), None);
        assert!(!set_registry_dns(gone, IpFamily::V4, &[]));
        assert!(!set_registry_dns(r"..\..\evil", IpFamily::V4, &[]));
        // Subscribing and cancelling must not leak or hang.
        let changed = Arc::new(Notify::new());
        let watch = watch_network(Arc::clone(&changed)).expect("change notifications");
        assert_eq!(Arc::strong_count(&changed), 2);
        drop(watch);
        assert_eq!(Arc::strong_count(&changed), 1);
    }
}
