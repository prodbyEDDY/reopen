//! Which network the PC is on, whose it is, and whether it leads to the internet.

use super::scan::Visibility;
use super::*;
use crate::adapters::NetworkKey;
use crate::webprobe::{self, Lane, Patience, Request, TlsVer};
use reopen_core::probe::{detect_network_isp, NetworkIspInfo};
use reopen_core::profiles::{compute_network_profile_id, resolve_country};

/// Profile used until the network was identified for the first time.
const UNKNOWN_NETWORK: &str = "unknown";
/// A router that does not answer is asked again this often and this many times.
const ROUTER_RETRY: Duration = Duration::from_secs(3);
const ROUTER_RETRIES: u8 = 5;
/// Pauses between attempts to find out the provider.
const ISP_RETRY: [Duration; 4] = [
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(600),
    Duration::from_secs(3600),
];
/// Network info endpoints (country / ISP / ASN). Mentioned in PRIVACY.md.
const ISP_ENDPOINTS: [&str; 3] = ["https://ipwho.is/", "https://ipinfo.io/json", "https://ifconfig.co/json"];

/// Neutral foreign host with a big enough file, to compare speeds with.
const SPEED_URL: &str = "https://speed.cloudflare.com/__down?bytes=131072";
/// Sites that are up in every country and blocked in none, apart from "whitelist only" times.
/// The last one is reachable without DNS.
const FOREIGN_URLS: [&str; 3] =
    ["https://www.microsoft.com/robots.txt", "https://www.google.com/generate_204", "https://1.1.1.1/"];
/// Domestic RU hosts used to recognise the mobile "whitelist only" regime.
const RU_WHITELIST_URLS: [&str; 2] = ["https://ya.ru/", "https://www.gosuslugi.ru/"];

#[derive(Default)]
pub(super) struct Memory {
    /// How many times the router was asked for its address and did not answer.
    silent_router: u8,
    isp_failures: usize,
    isp_retry_at: Option<Instant>,
}

/// What the preflight of a scan found out (Section 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Internet {
    Works,
    /// Only domestic sites open: mobile internet in Russia at times.
    WhitelistOnly,
    Offline,
}

impl Engine {
    /// Looks at the network and acts on a change: the results known for the new network are used
    /// at once, then the provider is looked up. `ask_isp` = also when nothing changed.
    pub async fn update_network(self: &Arc<Self>, store: &Arc<ServiceStateStore>, ask_isp: bool) {
        if !self.live || self.is_shutting_down() {
            return;
        }
        let Ok(mut memory) = self.network.try_lock() else {
            // Somebody is looking already, maybe from before this change: look again later.
            self.look_again_after(ROUTER_RETRY);
            return;
        };
        let Some(change) = self.identify_network(store, &mut memory).await else { return };
        if change.happened {
            store.log_redacted("info", "Network profile changed").await;
            self.forget_network_details().await;
            memory.isp_failures = 0;
            memory.isp_retry_at = None;
            self.reconcile(store).await;
        }
        if change.offline {
            return;
        }
        // Shown as offline although there is a network: only a site that answers proves otherwise.
        let doubtful = {
            let st = store.status.read().await;
            st.offline || st.whitelist_mode
        };
        if doubtful {
            let internet = self.internet().await;
            self.report_internet(store, internet, Visibility::Quiet).await;
        }
        // Through another VPN program the answer would be about the VPN, not about this network.
        let foreign_tunnel = store.status.read().await.conflicts.iter().any(|c| c.reason_code == "ACTIVE_VPN_TUNNEL");
        let provider_known = store.persisted.read().await.profile().is_some_and(|r| r.asn.is_some());
        let retry_due = memory.isp_retry_at.is_none_or(|t| Instant::now() >= t);
        if !foreign_tunnel && (ask_isp || change.happened || (!provider_known && retry_due)) {
            self.identify_provider(store, &mut memory, change.first_visit).await;
        }
    }

    fn look_again_after(&self, pause: Duration) {
        let changed = Arc::clone(&self.network_changed);
        tokio::spawn(async move {
            tokio::time::sleep(pause).await;
            changed.notify_one();
        });
    }

    /// Finds out which profile belongs to the network and makes it the current one.
    /// `None` = Windows did not answer: everything stays as it is.
    async fn identify_network(&self, store: &Arc<ServiceStateStore>, memory: &mut Memory) -> Option<Change> {
        let look = tokio::task::spawn_blocking(|| {
            let list = adapters::list_active_adapters()?;
            let key = adapters::network_key(&list);
            Ok::<_, String>((list, key))
        });
        let (list, key) = match look.await.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(found) => found,
            Err(e) => {
                tracing::error!("network check failed: {e}");
                return None;
            }
        };
        let gateway = list.first().and_then(|a| a.gateway).map(|g| g.to_string());
        if let Ok(mut a) = self.adapters.lock() {
            *a = list;
        }
        let offline = key == NetworkKey::Offline;
        let key = match key {
            NetworkKey::Known(key) => {
                memory.silent_router = 0;
                Some(key)
            }
            NetworkKey::Pending if memory.silent_router < ROUTER_RETRIES => {
                // Not a different network, just not up yet.
                memory.silent_router += 1;
                self.look_again_after(ROUTER_RETRY);
                None
            }
            NetworkKey::Pending => gateway,
            NetworkKey::Offline => None,
        };

        let locale = tokio::task::spawn_blocking(adapters::system_locale).await.ok().flatten();
        let mut change = Change { happened: false, first_visit: false, offline };
        {
            let mut p = store.persisted.write().await;
            let old = p.current_profile.clone();
            let new = match key {
                Some(key) => compute_network_profile_id(&key, ""),
                None if old.is_empty() => UNKNOWN_NETWORK.to_string(),
                None => old.clone(),
            };
            change.happened = old != new;
            if change.happened {
                // What was found before the network had a name belongs to it.
                if let Some(rec) = p.profiles.remove(UNKNOWN_NETWORK) {
                    p.profiles.entry(new.clone()).or_insert(rec);
                }
                change.first_visit = !p.profiles.get(&new).is_some_and(|r| r.last_scan_at.is_some());
                let country = p.profile().map(|r| r.country_code.clone()).filter(|c| !c.is_empty());
                p.current_profile = new;
                // Until the provider is known: most people do not change countries.
                let rec = p.profile_mut();
                if rec.country_code.is_empty() {
                    rec.country_code = resolve_country(None, country.as_deref(), None, locale.as_deref());
                }
            }
        }
        let newly_offline = offline && !store.status.read().await.offline;
        if change.happened || newly_offline {
            store
                .rebuild_view(|st| {
                    st.offline |= offline;
                    st.network.is_new_network &= !change.happened;
                })
                .await;
            store.persist().await;
            store.broadcast_status().await;
        }
        Some(change)
    }

    async fn forget_network_details(&self) {
        if let Ok(mut hosts) = self.hosts.lock() {
            hosts.clear();
        }
        self.check_services_soon(Duration::from_secs(5));
        let mut rt = self.rt.lock().await;
        rt.vpn_ips = None;
        rt.dns_retry_at = None;
        // One silent answer of the Safe DNS servers is enough here: this may be a hotel.
        rt.dns_checked = None;
        rt.dns_silent = 1;
    }

    /// Country, provider and ASN of the network; a network of a provider that was scanned before
    /// starts with those results.
    async fn identify_provider(self: &Arc<Self>, store: &Arc<ServiceStateStore>, memory: &mut Memory, first_visit: bool) {
        let info = self.lookup_provider().await;
        let Some(info) = info else {
            let pause = ISP_RETRY[memory.isp_failures.min(ISP_RETRY.len() - 1)];
            memory.isp_failures += 1;
            memory.isp_retry_at = Some(Instant::now() + pause);
            return;
        };
        memory.isp_failures = 0;
        memory.isp_retry_at = None;
        let (inherited, unknown) = {
            let mut p = store.persisted.write().await;
            let rec = p.profile_mut();
            rec.country_code = info.country_code.unwrap_or_default();
            rec.isp = info.isp;
            rec.asn = info.asn;
            let inherited = p.inherit_results();
            (inherited, p.profile().is_some_and(|r| r.last_scan_at.is_none()) && !p.first_run)
        };
        let ask_to_scan = first_visit && unknown;
        store
            .rebuild_view(|st| st.network.is_new_network |= ask_to_scan)
            .await;
        store.persist().await;
        store.broadcast_status().await;
        if inherited {
            store.log_redacted("info", "Same provider as before: starting with its results").await;
        }
        if ask_to_scan {
            let _ = store.events.send(ServiceEvent::Notification { code: "new_network".into(), service_id: None });
        }
        self.reconcile(store).await;
    }

    async fn lookup_provider(&self) -> Option<NetworkIspInfo> {
        let client = self.http_client();
        for endpoint in ISP_ENDPOINTS {
            let info = detect_network_isp(&client, endpoint).await;
            if info.detected_online && info.country_code.is_some() {
                return Some(info);
            }
        }
        None
    }

    pub(super) async fn internet(&self) -> Internet {
        if self.any_answers(&FOREIGN_URLS).await {
            Internet::Works
        } else if self.any_answers(&RU_WHITELIST_URLS).await {
            Internet::WhitelistOnly
        } else {
            Internet::Offline
        }
    }

    /// Asks several sites at once; the first answer settles it.
    async fn any_answers(&self, urls: &[&str]) -> bool {
        use futures_util::stream::{FuturesUnordered, StreamExt};
        let mut asked: FuturesUnordered<_> = urls.iter().map(|url| self.answers(url)).collect();
        while let Some(ok) = asked.next().await {
            if ok {
                return true;
            }
        }
        false
    }

    async fn answers(&self, url: &str) -> bool {
        let Some(answer) = self.fetch(url, 1, Patience::QUICK).await else { return false };
        if let Some(theirs) = answer.server_time {
            self.clock_error.store(theirs - chrono::Utc::now().timestamp(), Ordering::SeqCst);
        }
        answer.status.is_some()
    }

    /// Is the clock of this PC so wrong that VPN servers refuse it (they allow 30 to 120 s)?
    pub(super) async fn clock_is_wrong(&self) -> bool {
        self.internet().await == Internet::Works && self.clock_error.load(Ordering::SeqCst).abs() > 60
    }

    /// Speed of a neutral foreign host, to tell throttling from a slow line.
    pub(super) async fn control_speed(&self) -> Option<u32> {
        let answer = self.fetch(SPEED_URL, reopen_core::scanner::MIN_VERIFICATION_BYTES, Patience::NORMAL).await?;
        answer.kbps.filter(|_| answer.ok())
    }

    /// One request past the bypass and the VPN, with addresses from the system resolver.
    async fn fetch(&self, url: &str, want: usize, patience: Patience) -> Option<webprobe::Answer> {
        let mut origin = self.outside_origin();
        origin.lane = Some(Lane::next());
        let mut req = Request::parse(url, Vec::new(), TlsVer::Classic, origin)?;
        let lookup = tokio::net::lookup_host((req.host.as_str(), req.port));
        let found = tokio::time::timeout(CONNECT_TIMEOUT, lookup).await;
        let found: Vec<IpAddr> = found.ok()?.ok()?.map(|a| a.ip()).collect();
        // IPv4 first: a broken IPv6 is more common than a missing IPv4.
        let v4 = found.iter().filter(|ip| ip.is_ipv4()).take(2);
        let v6 = found.iter().filter(|ip| ip.is_ipv6()).take(1);
        req.ips = v4.chain(v6).copied().collect();
        req.want = want;
        req.patience = patience;
        Some(webprobe::get(&req).await)
    }

    /// For diagnostics: how many adapters there are and what kind, without names and addresses.
    pub(super) fn describe_adapters(&self) -> String {
        let Ok(list) = self.adapters.lock() else { return String::new() };
        let kinds: Vec<String> = list
            .iter()
            .map(|a| {
                format!(
                    "{}{}{}{}",
                    if a.tunnel { "tunnel" } else if a.has_mac { "lan" } else { "ppp" },
                    if a.ip4.is_some() { "+v4" } else { "" },
                    if a.static_v4.is_empty() { "+auto-dns" } else { "+static-dns" },
                    if a.uses_safe_dns_v4() { "(safe)" } else { "" },
                )
            })
            .collect();
        format!("[{}]", kinds.join(", "))
    }
}

struct Change {
    happened: bool,
    /// Nothing was found out about this network yet.
    first_visit: bool,
    offline: bool,
}
