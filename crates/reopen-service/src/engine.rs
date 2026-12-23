//! The real work of ReopenService: runs `winws2` (bypass) and `sing-box` (VPN), applies and
//! restores Safe DNS, scans services and picks strategies, auto-checks and game mode.
//!
//! Design: every RPC that changes the desired state updates `SystemStatus`/`PersistedState`
//! and then calls [`Engine::reconcile`], which brings the running processes and DNS in line
//! with the desired state. All long operations run without holding the status lock.
//!
//! * `network` — which network this is, whose it is, is it online
//! * `scan` — is a service blocked, and which strategy opens it
//! * `checks` — do the opened services still work

mod checks;
mod network;
mod scan;

use crate::adapters::{self, AdapterInfo};
use crate::netcfg::{self, SystemDnsRunner};
use crate::paths::Paths;
use crate::pipe_server::ServiceStateStore;
use crate::procs::ManagedProcess;
use crate::safe_dns;
use crate::state::PersistedState;
use crate::supervisor::{AutoCheckTracker, RestartBackoff};
use crate::webprobe::{Origin, BROWSER_UA};
use reopen_core::catalog::{CatalogService, ServiceCatalog};
use reopen_core::integrity::verify_winws2_bundle;
use reopen_core::singbox::{
    enforce_mutual_domain_exclusion, generate_ephemeral_probe_config, generate_singbox_config,
    SingboxGenOptions, TUN_INTERFACE_NAME,
};
use reopen_core::strategy::{
    compile_production_args, plan_profiles, write_hostlist_file, BypassEntry, CaptureLimits,
    ServiceProfileInput, StrategyCatalog, StrategySpec, PROBE_PORTS,
};
use reopen_ipc::{DnsMode, ServiceEvent, ServiceRoute, ServiceState, SystemStatus};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify};

pub const WINWS2_READY_MARKER: &str = "windivert initialized";
/// Ed25519 public key (64 hex chars) for signed catalog updates, baked in at release build time:
/// `REOPEN_CATALOG_PUBKEY=<hex> cargo build --release -p reopen-service`.
/// Without it remote catalog updates are disabled and the embedded catalog is used (Section 6.7).
const CATALOG_PUBKEY_HEX: Option<&str> = option_env!("REOPEN_CATALOG_PUBKEY");

fn catalog_pubkey() -> Option<[u8; 32]> {
    let hex_key = CATALOG_PUBKEY_HEX?;
    let bytes = hex::decode(hex_key.trim()).ok()?;
    bytes.try_into().ok()
}

/// Loads a previously downloaded catalog if its signature is valid and it is newer than the
/// embedded one. Any problem → embedded catalog (Section 6.7: bad signature = roll back).
fn load_cached_catalog(paths: &Paths, embedded: &ServiceCatalog) -> Option<ServiceCatalog> {
    let key = catalog_pubkey()?;
    let dir = paths.data_dir.join("catalog");
    let payload = std::fs::read(dir.join("services.json")).ok()?;
    let sig = std::fs::read_to_string(dir.join("services.json.sig")).ok()?;
    reopen_core::integrity::verify_catalog_signature(&key, &payload, &sig).ok()?;
    let cat = reopen_core::catalog::parse_and_validate_catalog(std::str::from_utf8(&payload).ok()?).ok()?;
    (cat.version > embedded.version).then_some(cat)
}
/// Defines a separate randomized fake (`fake_rnd_tls`) so profiles that don't use the preset keep
/// the stock `fake_default_tls` they were verified with.
const TLS_RND_LUA: &str = "fake_rnd_tls = tls_mod(fake_default_tls,'rnd,rndsni')\n";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
/// Strategies that work most often on Russian TSPU (bol-van preset2 profiles and community
/// reports, 2025–2026), tried first in Russia — the same role as the "ASN top" list of
/// Section 5.4 (b), but shipped with the app so it works without any server.
const RU_PREFERRED: &[&str] = &[
    "tls-t0-multidisorder-1-midsld",
    "tls-t3-fake-md5-multidisorder-yt",
    "tls-t3-fake-md5-badseq-multidisorder",
    "tls-t2-fakedsplit-badseq",
    "tls-t3-fake-autottl-multisplit",
    "tls-t1-multisplit-seqovl-tls",
    "tls-t2-fake-badseq",
    "tls-t3-hostfakesplit-autottl",
];
/// A child must stay up this long before its crash counter is reset (Section 5.7).
const STABLE_AFTER: Duration = Duration::from_secs(60);
/// Why a running VPN has no connection (`diagnose_vpn`), as opposed to one that did not start.
const VPN_VERDICTS: [&str; 3] = ["protocol_blocked", "server_unreachable", "clock_wrong"];
/// VPN server names are resolved again after this time.
const VPN_IPS_FRESH: Duration = Duration::from_secs(30 * 60);
/// Pause after Safe DNS could not be set or did not work.
const DNS_RETRY: Duration = Duration::from_secs(300);
const DNS_CHECK_EVERY: Duration = Duration::from_secs(50);

/// Addresses of the VPN servers, kept so that they are not resolved on every reconcile.
#[derive(Clone)]
struct VpnIps {
    /// Hash of the server hosts.
    key: u64,
    at: Instant,
    ips: Vec<IpAddr>,
}

/// One of the two engines (`winws2`, `sing-box`) and its restarts.
#[derive(Default)]
struct Child {
    process: Option<ManagedProcess>,
    /// Arguments or config it was started with last.
    config: String,
    started: Option<Instant>,
    backoff: RestartBackoff,
    /// Crashed or did not start: not before this moment.
    retry_at: Option<Instant>,
    /// Shown to the user until the next successful start.
    error: Option<String>,
}

impl Child {
    fn is_running(&mut self) -> bool {
        self.process.as_mut().is_some_and(|p| p.is_running())
    }

    /// A pause after a failure is for the same configuration only: another one may work.
    fn may_start(&self, config: &str) -> bool {
        self.config != config || self.retry_is_due()
    }

    fn retry_is_due(&self) -> bool {
        self.retry_at.is_none_or(|t| Instant::now() >= t)
    }

    fn started(&mut self, process: ManagedProcess, config: String) {
        self.process = Some(process);
        self.config = config;
        self.started = Some(Instant::now());
        self.retry_at = None;
        self.error = None;
    }

    /// `code` is shown at once when it did not start, and after the quick restarts when it
    /// started and crashed later.
    fn failed(&mut self, code: &str, show_now: bool) {
        let (delay, give_notice) = self.backoff.next_restart();
        self.retry_at = Some(Instant::now() + delay);
        self.started = None;
        if show_now || give_notice {
            self.error = Some(code.to_string());
        }
    }

    async fn stop(&mut self) -> bool {
        self.started = None;
        match self.process.take() {
            Some(p) => {
                p.kill().await;
                true
            }
            None => false,
        }
    }

    /// Not wanted any more: the next start begins with a clean record.
    fn reset(&mut self) {
        self.config.clear();
        self.backoff.record_stable();
        self.retry_at = None;
        self.error = None;
    }
}

#[derive(Default)]
struct Runtime {
    winws2: Child,
    singbox: Child,
    vpn_server_ips: Vec<IpAddr>,
    vpn_ips: Option<VpnIps>,
    /// After a Safe DNS failure: don't retry before this moment.
    dns_retry_at: Option<Instant>,
    dns_failed: bool,
    /// When Safe DNS in use was last asked whether it still answers, and how often it did not.
    dns_checked: Option<Instant>,
    dns_silent: u8,
}

/// Cached integrity results keyed by file size + mtime (hashing 80 MB on every reconcile is slow).
#[derive(Default)]
struct BinCache {
    winws2: Option<(u64, Vec<String>)>,
    singbox: Option<(u64, bool)>,
}

fn files_fingerprint(paths: &[std::path::PathBuf]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for p in paths {
        p.hash(&mut h);
        if let Ok(m) = std::fs::metadata(p) {
            m.len().hash(&mut h);
            if let Ok(t) = m.modified() {
                t.hash(&mut h);
            }
        } else {
            0u8.hash(&mut h);
        }
    }
    h.finish()
}

pub struct Engine {
    pub paths: Paths,
    /// Disabled in unit tests: no processes, no DNS, no network side effects.
    pub live: bool,
    pub catalog: ServiceCatalog,
    pub strategies: StrategyCatalog,
    #[cfg(windows)]
    job: Option<crate::supervisor::ChildJobObject>,
    rt: Mutex<Runtime>,
    adapters: std::sync::Mutex<Vec<AdapterInfo>>,
    /// Wakes the background loop to look at the network again.
    pub network_changed: Arc<Notify>,
    network: Mutex<network::Memory>,
    checks: std::sync::Mutex<checks::Schedule>,
    /// One round of checks at a time.
    check_lock: Mutex<()>,
    /// One scan at a time, started by the user or by a check.
    scan_lock: Mutex<()>,
    /// One measurement of the VPN servers at a time: they share a config file.
    ping_lock: Mutex<()>,
    /// Stops the scan of a check: the user wants to scan, or a game started.
    pub check_stop: StopButton,
    /// Services that a check is looking for a new strategy for right now.
    repicking: std::sync::Mutex<BTreeSet<String>>,
    hosts: std::sync::Mutex<scan::HostCache>,
    http: std::sync::Mutex<Option<(Option<Ipv4Addr>, reqwest::Client)>>,
    /// The ports of our checks are never given to other programs, so the bypass may always
    /// leave them alone; otherwise only while checks run.
    probe_ports_free: AtomicBool,
    /// We started WinDivert at least once since it was last unloaded.
    driver_loaded: AtomicBool,
    /// Interface of our VPN tunnel, 0 = the VPN is off.
    tunnel: AtomicU32,
    /// Seconds that the clock of this PC is behind, by the last site that answered.
    clock_error: AtomicI64,
    dns_work: std::sync::Mutex<()>,
    /// Set on service stop: no reconcile may start anything or touch DNS any more.
    shutting_down: AtomicBool,
    /// Anti-cheat the user chose to ignore ("turn bypass on anyway"), until it exits.
    game_override: std::sync::Mutex<Option<String>>,
    bin_cache: std::sync::Mutex<BinCache>,
}

/// Tells everybody who waits for it to stop, and those who come later that it was pressed.
#[derive(Default)]
pub struct StopButton {
    pressed: AtomicBool,
    wake: Notify,
}

impl StopButton {
    pub fn press(&self) {
        self.pressed.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    pub fn reset(&self) {
        self.pressed.store(false, Ordering::SeqCst);
    }

    pub fn is_pressed(&self) -> bool {
        self.pressed.load(Ordering::SeqCst)
    }

    /// Returns when the button is pressed, at once if it was before.
    pub async fn pressed(&self) {
        loop {
            let mut woken = std::pin::pin!(self.wake.notified());
            // Registered before the look, so that a press in between is not missed.
            woken.as_mut().enable();
            if self.is_pressed() {
                return;
            }
            woken.await;
        }
    }
}

/// Strategies for services that were not checked on this network yet.
#[derive(Debug, Default)]
struct Guesses {
    /// What opened another service on the same infrastructure here.
    by_group: BTreeMap<String, String>,
    /// What opens most services here or on similar networks.
    general: String,
}

impl Guesses {
    fn for_service(&self, svc: &CatalogService) -> &str {
        self.by_group.get(&svc.infra_group).unwrap_or(&self.general)
    }
}

/// Latency through one server of the probe sing-box on `port`; `None` = no answer.
async fn measure_ping(server_id: &str, port: u16) -> Option<u32> {
    let password = reopen_core::singbox::PROBE_SOCKS_PASSWORD;
    let proxy = reqwest::Proxy::all(format!("socks5h://{server_id}:{password}@127.0.0.1:{port}")).ok()?;
    let client = reqwest::Client::builder().proxy(proxy).timeout(Duration::from_secs(5)).build().ok()?;
    let ask = || client.get("https://www.gstatic.com/generate_204").send();
    // First request warms the connection up, the second is measured.
    let _ = ask().await;
    let started = Instant::now();
    let answer = ask().await.ok()?;
    (answer.status().as_u16() < 500).then(|| started.elapsed().as_millis() as u32)
}

impl Engine {
    pub fn new(paths: Paths, live: bool) -> Self {
        let embedded = reopen_core::catalog::load_embedded_catalog()
            .expect("embedded services catalog must be valid");
        let catalog = if live {
            load_cached_catalog(&paths, &embedded).unwrap_or(embedded)
        } else {
            embedded
        };
        let strategies = reopen_core::strategy::load_embedded_strategies()
            .expect("embedded strategies catalog must be valid");
        Self {
            paths,
            live,
            catalog,
            strategies,
            #[cfg(windows)]
            job: if live {
                crate::supervisor::ChildJobObject::new().ok()
            } else {
                None
            },
            rt: Mutex::default(),
            adapters: std::sync::Mutex::default(),
            network_changed: Arc::default(),
            network: Mutex::default(),
            checks: std::sync::Mutex::default(),
            check_lock: Mutex::default(),
            scan_lock: Mutex::default(),
            ping_lock: Mutex::default(),
            check_stop: StopButton::default(),
            repicking: std::sync::Mutex::default(),
            hosts: std::sync::Mutex::default(),
            http: std::sync::Mutex::default(),
            probe_ports_free: AtomicBool::new(true),
            driver_loaded: AtomicBool::new(false),
            tunnel: AtomicU32::new(0),
            clock_error: AtomicI64::new(0),
            dns_work: std::sync::Mutex::default(),
            shutting_down: AtomicBool::new(false),
            game_override: std::sync::Mutex::new(None),
            bin_cache: std::sync::Mutex::new(BinCache::default()),
        }
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Remembers that the user turned bypass on while this anti-cheat runs.
    pub fn set_game_override(&self, anticheat: Option<String>) {
        if let Ok(mut g) = self.game_override.lock() {
            *g = anticheat;
        }
    }

    pub fn game_override(&self) -> Option<String> {
        self.game_override.lock().ok().and_then(|g| g.clone())
    }

    fn winws2_files(&self) -> Vec<std::path::PathBuf> {
        reopen_core::integrity::load_embedded_manifest()
            .map(|m| {
                m.zapret
                    .files
                    .keys()
                    .map(|rel| self.paths.install_dir.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR)))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn winws2_bad_files(&self) -> Vec<String> {
        let key = files_fingerprint(&self.winws2_files());
        if let Ok(c) = self.bin_cache.lock() {
            if let Some((k, v)) = &c.winws2 {
                if *k == key {
                    return v.clone();
                }
            }
        }
        let bad = verify_winws2_bundle(&self.paths.install_dir)
            .unwrap_or_else(|_| vec!["winws2/winws2.exe".to_string()]);
        if let Ok(mut c) = self.bin_cache.lock() {
            c.winws2 = Some((key, bad.clone()));
        }
        bad
    }

    fn singbox_ok(&self) -> bool {
        let key = files_fingerprint(&[self.paths.singbox_exe()]);
        if let Ok(c) = self.bin_cache.lock() {
            if let Some((k, v)) = c.singbox {
                if k == key {
                    return v;
                }
            }
        }
        let ok = reopen_core::integrity::verify_singbox_binary(&self.paths.install_dir).unwrap_or(false);
        if let Ok(mut c) = self.bin_cache.lock() {
            c.singbox = Some((key, ok));
        }
        ok
    }

    /// Re-checks binaries (cheap when unchanged) and updates the status; true if winws2 is intact.
    pub async fn refresh_missing(&self, store: &Arc<ServiceStateStore>) -> bool {
        if !self.live {
            return true;
        }
        let missing = self.missing_binaries();
        let ok = !missing.iter().any(|p| p.starts_with("winws2/"));
        let changed = {
            let mut st = store.status.write().await;
            let changed = st.missing_binaries != missing;
            st.missing_binaries = missing;
            changed
        };
        if changed {
            store.broadcast_status().await;
        }
        ok
    }

    pub fn service(&self, id: &str) -> Option<&CatalogService> {
        self.catalog.services.iter().find(|s| s.id == id)
    }

    fn strategy(&self, id: &str) -> Option<&StrategySpec> {
        self.strategies.strategies.iter().find(|s| s.id == id)
    }

    /// Strategies to try first in this country when nothing is known about the network.
    fn country_favourites(&self, country: &str) -> &'static [&'static str] {
        if country == "RU" {
            RU_PREFERRED
        } else {
            &[]
        }
    }

    fn guesses(&self, p: &PersistedState) -> Guesses {
        let mut by_group = BTreeMap::new();
        let opened = p.profile().into_iter().flat_map(|rec| &rec.results);
        for (id, res) in opened.filter(|(_, r)| r.state == ServiceState::Ok) {
            if let (Some(svc), Some(s)) = (self.service(id), &res.strategy_id) {
                if svc.infra_group != "standalone" && self.strategy(s).is_some() {
                    by_group.entry(svc.infra_group.clone()).or_insert_with(|| s.clone());
                }
            }
        }
        let general = p
            .known_strategies()
            .into_iter()
            .chain(self.country_favourites(&p.country()).iter().map(|s| s.to_string()))
            .find(|s| self.strategy(s).is_some())
            .unwrap_or_else(|| self.default_tls_strategy().id.clone());
        Guesses { by_group, general }
    }

    /// Lowest invasiveness, then best rank TLS strategy — used when there is nothing to go by.
    pub fn default_tls_strategy(&self) -> &StrategySpec {
        self.strategies
            .strategies
            .iter()
            .filter(|s| s.protocol == "tls" && !s.requires_tcp_timestamps)
            .min_by_key(|s| (s.invasiveness, s.rank))
            .expect("catalog has TLS strategies")
    }

    /// Missing or altered binaries (antivirus quarantine — screen 16).
    pub fn missing_binaries(&self) -> Vec<String> {
        let mut bad = self.winws2_bad_files();
        if !self.singbox_ok() {
            bad.push("sing-box/sing-box.exe".to_string());
        }
        bad
    }

    fn winws2_missing(&self) -> bool {
        !self.winws2_bad_files().is_empty()
    }

    /// The static Lua preset must have exactly our content (it runs inside an elevated process).
    fn ensure_tls_rnd_preset(&self) -> bool {
        let path = self.paths.winws2_dir().join("lua").join("reopen-tls-rnd.lua");
        match std::fs::read_to_string(&path) {
            Ok(s) if s.replace("\r\n", "\n") == TLS_RND_LUA => true,
            _ => std::fs::write(&path, TLS_RND_LUA).is_ok(),
        }
    }

    // ------------------------------------------------------------------ startup / shutdown

    /// Called once when the service starts: brings up whatever was on before.
    pub async fn startup(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        if !self.live {
            return;
        }
        let _ = std::fs::create_dir_all(&self.paths.data_dir);
        let _ = std::fs::create_dir_all(self.paths.hostlists_dir());
        // Leftover VPN configs contain secrets; they are regenerated when needed.
        let _ = std::fs::remove_file(self.paths.singbox_config_file());
        let _ = std::fs::remove_file(self.paths.singbox_probe_config_file());
        let me = Arc::clone(self);
        // Reads about 80 MB, which takes several seconds right after Windows has started.
        let look_around = tokio::task::spawn_blocking(move || {
            let others = netcfg::dynamic_tcp_ports();
            let free = others.first > PROBE_PORTS.last || others.last < PROBE_PORTS.first;
            me.probe_ports_free.store(free, Ordering::SeqCst);
            me.missing_binaries()
        });
        // The network is almost always the one of the last session: protect it at once, also
        // when Wi-Fi is not up yet, and find out more afterwards. DNS left over from a crash is
        // put right here too: kept if it is still wanted, restored if not.
        self.reconcile(store).await;
        let missing = look_around.await.unwrap_or_default();
        if !missing.is_empty() {
            store.status.write().await.missing_binaries = missing;
            store.broadcast_status().await;
        }
        self.update_network(store, true).await;
        self.reconcile(store).await;
    }

    /// Stops children and restores DNS (service stop, uninstall, reset).
    pub async fn shutdown(self: &Arc<Self>) {
        if !self.live {
            return;
        }
        // Flag first: any reconcile waiting for the lock will see it and do nothing.
        self.shutting_down.store(true, Ordering::SeqCst);
        let mut rt = self.rt.lock().await;
        rt.winws2.stop().await;
        rt.singbox.stop().await;
        let _ = std::fs::remove_file(self.paths.singbox_config_file());
        let _ = std::fs::remove_file(self.paths.singbox_probe_config_file());
        // Restore while still holding the lock, so nothing can re-apply Safe DNS afterwards.
        self.restore_dns().await;
    }

    // ------------------------------------------------------------------ reconcile

    /// Brings processes and DNS in line with the desired state in `SystemStatus`.
    pub async fn reconcile(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        if !self.live {
            return;
        }
        // Lock first, then read the desired state: concurrent reconciles apply in order and the
        // last one always sees the newest state.
        if self.is_shutting_down() {
            return;
        }
        let mut rt = self.rt.lock().await;
        if self.is_shutting_down() {
            return;
        }
        let (st, guesses) = {
            let p = store.persisted.read().await;
            let guesses = self.guesses(&p);
            let st = store.status.read().await.clone();
            (st, guesses)
        };
        let vpn_restarted = self.sync_vpn(store, &mut rt, &st).await;
        self.sync_bypass(store, &mut rt, &st, &guesses).await;
        let dns_error = self.sync_dns(store, &mut rt, &st).await;
        let bypass_error = if st.bypass_on { rt.winws2.error.clone().or(dns_error) } else { None };
        let vpn_error = if st.vpn_on { rt.singbox.error.clone() } else { None };
        drop(rt);

        let changed = {
            let mut s = store.status.write().await;
            // Connectivity verdicts from diagnose_vpn survive while the same VPN keeps running.
            let vpn_error = match (&vpn_error, s.vpn_error.as_deref()) {
                (None, Some(c)) if st.vpn_on && !vpn_restarted && VPN_VERDICTS.contains(&c) => Some(c.to_string()),
                _ => vpn_error,
            };
            let changed = s.bypass_error != bypass_error || s.vpn_error != vpn_error;
            s.bypass_error = bypass_error;
            s.vpn_error = vpn_error;
            changed
        };
        if changed {
            store.broadcast_status().await;
        }
    }

    /// VPN first: the bypass needs the TUN index and the server addresses.
    /// Returns `true` if sing-box was (re)started.
    async fn sync_vpn(self: &Arc<Self>, store: &Arc<ServiceStateStore>, rt: &mut Runtime, st: &SystemStatus) -> bool {
        if !st.vpn_on || !st.vpn_configured {
            if rt.singbox.stop().await {
                store.log_redacted("info", "VPN stopped").await;
            }
            rt.singbox.reset();
            self.tunnel.store(0, Ordering::SeqCst);
            rt.vpn_server_ips.clear();
            let _ = std::fs::remove_file(self.paths.singbox_config_file());
            return false;
        }
        let (config, ips) = match self.build_singbox_config(store, st, rt.vpn_ips.take()).await {
            Ok(built) => built,
            Err(code) => {
                rt.singbox.error = Some(code);
                return false;
            }
        };
        rt.vpn_server_ips = ips.ips.clone();
        rt.vpn_ips = Some(ips);
        if rt.singbox.is_running() && rt.singbox.config == config {
            rt.singbox.error = None;
            return false;
        }
        if rt.singbox.process.is_none() && !rt.singbox.may_start(&config) {
            return false;
        }
        rt.singbox.stop().await;
        self.tunnel.store(0, Ordering::SeqCst);
        match self.start_singbox(&config).await {
            Ok((process, ifidx)) => {
                rt.singbox.started(process, config);
                self.tunnel.store(ifidx, Ordering::SeqCst);
                store.log_redacted("info", "VPN started").await;
                let (e, s2) = (Arc::clone(self), Arc::clone(store));
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    e.diagnose_vpn(&s2).await;
                });
            }
            Err(code) => {
                rt.singbox.config = config;
                rt.singbox.failed(&code, true);
            }
        }
        true
    }

    async fn sync_bypass(&self, store: &Arc<ServiceStateStore>, rt: &mut Runtime, st: &SystemStatus, guesses: &Guesses) {
        if !st.bypass_on || st.game_pause_active.is_some() {
            if rt.winws2.stop().await {
                store.log_redacted("info", "Bypass engine stopped").await;
            }
            // Anti-cheats object to the driver itself, also when nothing uses it.
            if st.game_pause_active.is_some() && self.driver_loaded.swap(false, Ordering::SeqCst) {
                tokio::task::spawn_blocking(netcfg::stop_windivert_driver).await.ok();
            }
            rt.winws2.reset();
            return;
        }
        let limits = CaptureLimits {
            tun_ifidx: self.tun_ifidx(),
            probe_ports: (self.probe_ports_free.load(Ordering::SeqCst) || self.scan_lock.try_lock().is_err())
                .then_some(PROBE_PORTS),
        };
        let args = match self.build_winws2_args(st, guesses, limits, &rt.vpn_server_ips) {
            Ok(Some(args)) => args,
            Ok(None) => {
                // Nothing to bypass (all services work directly or go through VPN).
                rt.winws2.stop().await;
                rt.winws2.reset();
                return;
            }
            Err(code) => {
                rt.winws2.error = Some(code);
                return;
            }
        };
        let config = args.join("\n");
        if rt.winws2.is_running() && rt.winws2.config == config {
            rt.winws2.error = None;
            return;
        }
        if rt.winws2.process.is_none() && !rt.winws2.may_start(&config) {
            return;
        }
        rt.winws2.stop().await;
        match self.start_winws2(&args, Duration::from_millis(2500)).await {
            Ok(process) => {
                rt.winws2.started(process, config);
                store.log_redacted("info", "Bypass engine started").await;
            }
            // Antivirus holding a file, driver load hiccup: tried again later.
            Err(code) => {
                rt.winws2.config = config;
                rt.winws2.failed(&code, true);
            }
        }
    }

    fn tun_ifidx(&self) -> Option<u32> {
        Some(self.tunnel.load(Ordering::SeqCst)).filter(|i| *i != 0)
    }

    /// Safe DNS as wanted, on the adapters connected now. Returns the error to show.
    async fn sync_dns(self: &Arc<Self>, store: &Arc<ServiceStateStore>, rt: &mut Runtime, st: &SystemStatus) -> Option<String> {
        let want = st.bypass_on
            && match st.settings.dns_mode {
                DnsMode::Always => true,
                DnsMode::Off => false,
                DnsMode::Auto => self.dns_needed(store).await,
            };
        let path = self.paths.dns_snapshot_file();
        let applied = safe_dns::is_applied(&path);
        let paused = rt.dns_retry_at.is_some_and(|t| Instant::now() < t);
        if !want {
            if !applied {
                rt.dns_retry_at = None;
            } else if !paused {
                let left = self.restore_dns().await;
                rt.dns_retry_at = (left > 0).then(|| Instant::now() + DNS_RETRY);
                store.log_redacted("info", "DNS restored").await;
            }
            rt.dns_failed = false;
            return None;
        }
        if paused {
            return rt.dns_failed.then(|| "dns_failed".into());
        }
        rt.dns_failed = false;
        let connected = tokio::task::spawn_blocking(adapters::list_active_adapters).await.ok()?.ok()?;
        let complete = connected.is_empty() || !safe_dns::needs_apply(&path, &connected);
        if complete && (!applied || rt.dns_checked.is_some_and(|t| t.elapsed() < DNS_CHECK_EVERY)) {
            return None;
        }
        let doh = self.http_client();
        let doh = (adapters::windows_build() >= 22_000).then_some(&doh);
        let usable = safe_dns::usable_servers(doh).await;
        rt.dns_checked = Some(Instant::now());
        rt.dns_silent = if usable.is_some() { 0 } else { rt.dns_silent.saturating_add(1) };
        if complete {
            // The network changed (a hotel with a login page) or began to filter them: with
            // servers that do not answer nothing works at all, so go back to the user's own.
            if rt.dns_silent >= 2 {
                self.restore_dns().await;
                rt.dns_silent = 0;
                store.log_redacted("warn", "Safe DNS does not answer here: DNS restored").await;
            }
            return None;
        }
        let failure = match usable {
            // Servers that do not answer here would cut the user off from everything.
            Some(servers) => {
                let me = Arc::clone(self);
                let task = tokio::task::spawn_blocking(move || {
                    let _turn = me.dns_turn();
                    if me.is_shutting_down() {
                        return Err("the service is stopping".into());
                    }
                    safe_dns::apply(&path, &connected, &servers, &SystemDnsRunner)
                });
                match task.await.unwrap_or_else(|e| Err(e.to_string())) {
                    Ok(applied) if self.system_dns_answers().await => {
                        rt.dns_retry_at = (applied.failed > 0).then(|| Instant::now() + DNS_RETRY);
                        store.log_redacted("info", "Safe DNS applied (IPv4 + IPv6)").await;
                        return None;
                    }
                    Ok(_) => "names are not resolved with it".to_string(),
                    Err(e) => e,
                }
            }
            // No internet at all is not a problem of Safe DNS; it will be tried again soon.
            None if !self.isp_dns_answers().await => return None,
            None => "the servers do not answer on this network".to_string(),
        };
        // Roll back whatever was changed and try again later, not on every click.
        self.restore_dns().await;
        rt.dns_failed = true;
        rt.dns_retry_at = Some(Instant::now() + DNS_RETRY);
        store.log_redacted("error", &format!("Safe DNS failed: {failure}")).await;
        Some("dns_failed".into())
    }

    /// Gives the user's own DNS settings back; returns how many adapters could not be restored.
    async fn restore_dns(self: &Arc<Self>) -> usize {
        let me = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _turn = me.dns_turn();
            safe_dns::restore(&me.paths.dns_snapshot_file(), &SystemDnsRunner).failed
        })
        .await
        .unwrap_or_default()
    }

    /// Changes of DNS settings take turns. A task that starts one can be stopped, the change
    /// itself goes on, and the next one must not get in its way.
    fn dns_turn(&self) -> std::sync::MutexGuard<'_, ()> {
        self.dns_work.lock().unwrap_or_else(|broken| broken.into_inner())
    }

    /// Can programs resolve names now?
    async fn system_dns_answers(&self) -> bool {
        for host in ["dns.google:443", "one.one.one.one:443", "www.microsoft.com:443"] {
            let lookup = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(host));
            if lookup.await.is_ok_and(|found| found.is_ok_and(|mut ips| ips.next().is_some())) {
                return true;
            }
        }
        false
    }

    async fn isp_dns_answers(&self) -> bool {
        match self.isp_resolvers().first() {
            Some(server) => safe_dns::resolver_works(*server).await,
            None => false,
        }
    }

    async fn dns_needed(&self, store: &Arc<ServiceStateStore>) -> bool {
        let p = store.persisted.read().await;
        let st = store.status.read().await;
        let Some(rec) = p.profile() else { return false };
        rec.results.iter().any(|(id, r)| {
            r.dns_blocked && st.services.get(id).map(|s| s.enabled).unwrap_or(false)
        }) || rec.custom_results.values().any(|r| r.dns_blocked)
    }

    /// Builds production winws2 arguments from enabled services. `Ok(None)` = nothing to do.
    fn build_winws2_args(
        &self,
        st: &SystemStatus,
        guesses: &Guesses,
        limits: CaptureLimits,
        vpn_ips: &[IpAddr],
    ) -> Result<Option<Vec<String>>, String> {
        if self.winws2_missing() {
            return Err("binary_missing".into());
        }
        if !self.ensure_tls_rnd_preset() {
            return Err("integrity_failed".into());
        }
        let known = |id: &Option<String>| id.clone().filter(|id| self.strategy(id).is_some());
        let mut entries: Vec<BypassEntry> = Vec::new();
        let mut vpn_domains: Vec<String> = Vec::new();

        for svc in st.services.values() {
            let Some(cat) = self.service(&svc.id) else { continue };
            if !svc.enabled {
                continue;
            }
            if svc.route == ServiceRoute::Vpn && st.vpn_on {
                vpn_domains.extend(cat.domains.iter().cloned());
                continue;
            }
            if svc.route != ServiceRoute::Bypass {
                continue;
            }
            let include = match svc.state {
                ServiceState::Ok => svc.strategy_id.is_some(),
                ServiceState::Waiting | ServiceState::Failed | ServiceState::Scanning => true,
                _ => false,
            };
            if !include {
                continue;
            }
            let strategy_id = known(&svc.strategy_id).unwrap_or_else(|| guesses.for_service(cat).to_string());
            // Services share CDN domains. The strategy that is proven for a service wins, above
            // all on the hosts it was proven with.
            let sure = 2 * u32::from(svc.state == ServiceState::Ok) + u32::from(svc.pinned);
            let hosts: Vec<String> = cat.test_endpoints.iter().filter_map(|u| scan::host_of(u)).collect();
            let covers_a_test = |d: &str| hosts.iter().any(|h| h == d || h.ends_with(&format!(".{d}")));
            entries.push(BypassEntry {
                strategy_id,
                domains: cat.domains.iter().map(|d| (d.clone(), sure + 4 * u32::from(covers_a_test(d)))).collect(),
            });
        }
        for cd in &st.custom_domains {
            if !cd.enabled {
                continue;
            }
            if cd.route == ServiceRoute::Vpn && st.vpn_on {
                vpn_domains.push(cd.domain.clone());
                continue;
            }
            if cd.route != ServiceRoute::Bypass
                || matches!(cd.state, ServiceState::Direct | ServiceState::NeedVpn | ServiceState::GeoBlock)
            {
                continue;
            }
            // What the user typed in is more specific than any list of ours.
            entries.push(BypassEntry {
                strategy_id: known(&cd.strategy_id).unwrap_or_else(|| guesses.general.clone()),
                domains: vec![(cd.domain.clone(), 10)],
            });
        }
        // Voice and video calls go over UDP (Discord RTC, WebRTC/STUN in messengers): they need
        // their own payload-based profiles, not hostlists (Section 5.6).
        let country = st
            .settings
            .country_override
            .clone()
            .unwrap_or_else(|| st.network.country_code.clone());
        let mut want_discord_voice = false;
        let mut want_stun = false;
        for svc in st.services.values() {
            let Some(cat) = self.service(&svc.id) else { continue };
            if !svc.enabled
                || svc.route != ServiceRoute::Bypass
                || !cat.regions.contains_key(&country)
                || !cat.protocols.iter().any(|p| p == "udp-voice")
                || matches!(svc.state, ServiceState::Direct | ServiceState::NeedVpn | ServiceState::GeoBlock | ServiceState::Disabled)
            {
                continue;
            }
            want_stun = true;
            if cat.infra_group == "discord" || svc.id == "discord" {
                want_discord_voice = true;
            }
        }
        if entries.is_empty() && !want_stun {
            return Ok(None);
        }

        let hl_dir = self.paths.hostlists_dir();
        let _ = std::fs::create_dir_all(&hl_dir);
        let mut profiles = Vec::new();
        for (idx, (sid, domains)) in plan_profiles(&entries).iter().enumerate() {
            let (clean, _) = enforce_mutual_domain_exclusion(domains, &vpn_domains);
            if clean.is_empty() {
                continue;
            }
            let path = hl_dir.join(format!("profile-{idx}.txt"));
            write_hostlist_file(&path, &clean).map_err(|_| "hostlist_failed".to_string())?;
            let strategy = self
                .strategy(sid)
                .cloned()
                .ok_or_else(|| "unknown_strategy".to_string())?;
            profiles.push(ServiceProfileInput {
                profile_name: format!("p{idx}"),
                hostlist_path: path,
                strategy,
                block_quic_fallback: true,
            });
        }
        let voice: [(bool, &str); 2] = [
            (want_discord_voice, "udp-discord-t3-fake-zeros"),
            (want_stun, "stun-t3-fake-zeros"),
        ];
        for (wanted, sid) in voice {
            if !wanted {
                continue;
            }
            if let Some(strategy) = self.strategy(sid).cloned() {
                profiles.push(ServiceProfileInput {
                    profile_name: sid.to_string(),
                    // Payload-based profile: the hostlist is not used for UDP voice.
                    hostlist_path: hl_dir.join("profile-voice.txt"),
                    strategy,
                    block_quic_fallback: false,
                });
            }
        }
        if profiles.is_empty() {
            return Ok(None);
        }
        compile_production_args(
            &self.paths.install_dir,
            &hl_dir,
            &profiles,
            vpn_ips,
            limits,
        )
        .map(Some)
        .map_err(|_| "allowlist_rejected".to_string())
    }

    /// Starts winws2 and waits until it catches packets. What can be put right at once is: a
    /// driver entry left by a deleted program, and a start that failed for no reason (that
    /// happens now and then when several start at the same moment).
    async fn start_winws2(&self, args: &[String], patience: Duration) -> Result<ManagedProcess, String> {
        let first = self.spawn_winws2(args, patience).await;
        let again = match first.as_ref().err().map(String::as_str) {
            Some("driver_failed") => {
                tokio::task::spawn_blocking(netcfg::remove_dead_windivert_entry).await.unwrap_or(false)
            }
            Some("winws2_exited") => {
                tokio::time::sleep(Duration::from_millis(200)).await;
                true
            }
            _ => false,
        };
        if again {
            self.spawn_winws2(args, patience).await
        } else {
            first
        }
    }

    async fn spawn_winws2(&self, args: &[String], patience: Duration) -> Result<ManagedProcess, String> {
        if !self.winws2_bad_files().is_empty() {
            return Err("integrity_failed".into());
        }
        self.driver_loaded.store(true, Ordering::SeqCst);
        let mut p = ManagedProcess::spawn(
            &self.paths.winws2_exe(),
            args,
            &self.paths.winws2_dir(),
            #[cfg(windows)]
            self.job.as_ref(),
            Some(WINWS2_READY_MARKER),
        )
        .map_err(|_| "spawn_failed".to_string())?;
        if p.wait_ready(patience).await {
            return Ok(p);
        }
        // Give the output readers a moment to collect the last lines before classifying.
        tokio::time::sleep(Duration::from_millis(250)).await;
        let tail = p.tail().join(" | ");
        tracing::warn!("winws2 exited during start with {:?}: {tail}", p.exit_code());
        p.kill().await;
        let lower = tail.to_ascii_lowercase();
        Err(if lower.contains("windivert") || lower.contains("secure boot") {
            "driver_failed".into()
        } else {
            "winws2_exited".into()
        })
    }

    // ------------------------------------------------------------------ VPN

    async fn build_singbox_config(
        &self,
        store: &Arc<ServiceStateStore>,
        st: &SystemStatus,
        cached: Option<VpnIps>,
    ) -> Result<(String, VpnIps), String> {
        if !self.paths.singbox_exe().exists() {
            return Err("binary_missing".into());
        }
        let vault = store.load_vpn_vault().await.ok_or_else(|| "no_servers".to_string())?;
        if vault.servers.is_empty() {
            return Err("no_servers".into());
        }
        let selected = if st.settings.vpn_auto_fastest {
            "auto".to_string()
        } else {
            st.vpn_servers
                .iter()
                .find(|s| s.selected)
                .map(|s| s.id.clone())
                .unwrap_or_else(|| "auto".into())
        };
        let mut vpn_domains = Vec::new();
        let mut direct_domains = Vec::new();
        let mut bypass_domains = Vec::new();
        for svc in st.services.values() {
            let Some(cat) = self.service(&svc.id) else { continue };
            if !svc.enabled {
                continue;
            }
            match svc.route {
                ServiceRoute::Vpn => vpn_domains.extend(cat.domains.iter().cloned()),
                ServiceRoute::Direct => direct_domains.extend(cat.domains.iter().cloned()),
                ServiceRoute::Bypass => bypass_domains.extend(cat.domains.iter().cloned()),
            }
        }
        for cd in &st.custom_domains {
            if !cd.enabled {
                continue;
            }
            match cd.route {
                ServiceRoute::Vpn => vpn_domains.push(cd.domain.clone()),
                ServiceRoute::Direct => direct_domains.push(cd.domain.clone()),
                ServiceRoute::Bypass => bypass_domains.push(cd.domain.clone()),
            }
        }
        // Bypass services must not be proxied in "all traffic" mode either: they go direct and
        // winws2 handles them. One domain never goes to both (Section 7.4).
        if st.bypass_on {
            direct_domains.extend(bypass_domains);
        }
        let opts = SingboxGenOptions {
            scope: st.settings.vpn_scope,
            ru_direct: st.settings.vpn_ru_direct,
            selected_server_id: selected,
            vpn_domains,
            direct_domains,
            rules_dir: self.paths.rules_dir().to_string_lossy().to_string(),
            cache_db_path: self
                .paths
                .singbox_work_dir()
                .join("cache.db")
                .to_string_lossy()
                .to_string(),
        };
        let cfg = generate_singbox_config(&vault.servers, &opts).map_err(|_| "config_failed".to_string())?;
        let text = serde_json::to_string_pretty(&cfg).map_err(|_| "config_failed".to_string())?;

        let key = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            for srv in &vault.servers {
                srv.host.hash(&mut h);
                srv.port.hash(&mut h);
            }
            h.finish()
        };
        let old = cached.filter(|c| c.key == key);
        if let Some(fresh) = old.as_ref().filter(|c| c.at.elapsed() < VPN_IPS_FRESH) {
            return Ok((text, fresh.clone()));
        }
        // Resolve all server hostnames in parallel (bounded), with a short timeout each.
        let mut set = tokio::task::JoinSet::new();
        let mut ips = Vec::new();
        for srv in vault.servers.iter().take(64) {
            let host = srv.host.trim_matches(|c| c == '[' || c == ']').to_string();
            if let Ok(ip) = host.parse::<IpAddr>() {
                ips.push(ip);
                continue;
            }
            let port = srv.port;
            set.spawn(async move {
                tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host.as_str(), port)))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .map(|a| a.map(|x| x.ip()).collect::<Vec<_>>())
                    .unwrap_or_default()
            });
        }
        while let Some(r) = set.join_next().await {
            ips.extend(r.unwrap_or_default());
        }
        // Names with changing addresses: the ones in use must not drop out of the list.
        ips.extend(old.into_iter().flat_map(|c| c.ips));
        ips.sort();
        ips.dedup();
        ips.truncate(64);
        Ok((text, VpnIps { key, at: Instant::now(), ips }))
    }

    async fn start_singbox(&self, config: &str) -> Result<(ManagedProcess, u32), String> {
        if !self.singbox_ok() {
            return Err("integrity_failed".into());
        }
        let work = self.paths.singbox_work_dir();
        std::fs::create_dir_all(&work).map_err(|_| "config_failed".to_string())?;
        let cfg_path = self.paths.singbox_config_file();
        std::fs::write(&cfg_path, config).map_err(|_| "config_failed".to_string())?;
        let exe = self.paths.singbox_exe();
        let args = vec![
            "run".to_string(),
            "-c".to_string(),
            cfg_path.to_string_lossy().to_string(),
            "-D".to_string(),
            work.to_string_lossy().to_string(),
            "--disable-color".to_string(),
        ];
        let mut p = ManagedProcess::spawn(
            &exe,
            &args,
            &work,
            #[cfg(windows)]
            self.job.as_ref(),
            None,
        )
        .map_err(|_| "spawn_failed".to_string())?;
        // Ready = the TUN adapter exists. The first time Windows installs a driver for it.
        let mut ifidx = None;
        for _ in 0..100 {
            if !p.is_running() {
                break;
            }
            ifidx = adapters::interface_index(TUN_INTERFACE_NAME);
            if ifidx.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        match ifidx {
            Some(index) if p.is_running() => Ok((p, index)),
            // Without the adapter nothing goes through the VPN: that must not look like "on".
            _ => {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let tail = p.tail().join(" | ");
                tracing::warn!("sing-box did not start: {}", reopen_core::redact::redact_secrets(&tail, &[]));
                p.kill().await;
                let _ = std::fs::remove_file(&cfg_path);
                Err("vpn_start_failed".into())
            }
        }
    }

    /// Measures latency of every server with a short-lived sing-box that exposes a
    /// 127.0.0.1 SOCKS inbound routed per server (no TUN, no persistent port — D-008).
    pub async fn measure_pings(&self, store: &Arc<ServiceStateStore>) -> Option<BTreeMap<String, Option<u32>>> {
        if !self.live || !self.paths.singbox_exe().exists() {
            return None;
        }
        let _one_at_a_time = self.ping_lock.lock().await;
        let vault = store.load_vpn_vault().await?;
        if vault.servers.is_empty() {
            return None;
        }
        let port = match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l.local_addr().map(|a| a.port()).unwrap_or(0),
            Err(_) => return None,
        };
        if port == 0 {
            return None;
        }
        let Ok(cfg) = generate_ephemeral_probe_config(&vault.servers, port) else { return None };
        let path = self.paths.singbox_probe_config_file();
        let _ = std::fs::create_dir_all(self.paths.singbox_work_dir());
        if std::fs::write(&path, cfg.to_string()).is_err() {
            return None;
        }
        let args = vec![
            "run".to_string(),
            "-c".to_string(),
            path.to_string_lossy().to_string(),
            "--disable-color".to_string(),
        ];
        let Ok(mut p) = ManagedProcess::spawn(
            &self.paths.singbox_exe(),
            &args,
            &self.paths.singbox_work_dir(),
            #[cfg(windows)]
            self.job.as_ref(),
            None,
        ) else {
            let _ = std::fs::remove_file(&path);
            return None;
        };
        // Ready when the local SOCKS port accepts connections.
        let mut ready = false;
        for _ in 0..30 {
            if !p.is_running() {
                break;
            }
            if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        if !ready {
            p.kill().await;
            let _ = std::fs::remove_file(&path);
            return None;
        }
        let mut pings: BTreeMap<String, Option<u32>> = BTreeMap::new();
        let mut measuring = tokio::task::JoinSet::new();
        for srv in &vault.servers {
            // A few at a time: more would measure how busy the line is.
            if measuring.len() >= 8 {
                if let Some(Ok((id, ping))) = measuring.join_next().await {
                    pings.insert(id, ping);
                }
            }
            let id = srv.id.clone();
            measuring.spawn(async move {
                let ping = measure_ping(&id, port).await;
                (id, ping)
            });
        }
        while let Some(done) = measuring.join_next().await {
            if let Ok((id, ping)) = done {
                pings.insert(id, ping);
            }
        }
        p.kill().await;
        let _ = std::fs::remove_file(&path);
        {
            let mut st = store.status.write().await;
            for s in st.vpn_servers.iter_mut() {
                if let Some(v) = pings.get(&s.id) {
                    s.ping_ms = *v;
                }
            }
        }
        {
            let snap = store.status.read().await.vpn_servers.clone();
            store.persisted.write().await.vpn_servers = snap;
        }
        store.persist().await;
        store.broadcast_status().await;
        Some(pings)
    }

    /// Origin of a connection that goes past our own TUN (strong host model: the source address
    /// selects the interface). An ordinary one while the VPN is off.
    fn outside_origin(&self) -> Origin {
        let address = || self.adapters.lock().ok()?.iter().find_map(|a| a.ip4);
        Origin { lane: None, local_ip: self.tun_ifidx().and_then(|_| address()) }
    }

    async fn tcp_reachable_outside_tunnel(&self, host: &str, port: u16) -> bool {
        let targets: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|it| it.filter(|a| a.is_ipv4()).take(2).collect())
                .unwrap_or_default(),
        };
        let origin = self.outside_origin();
        for target in targets {
            let by = tokio::time::Instant::now() + CONNECT_TIMEOUT;
            if crate::webprobe::connect(&origin, target, by).await.is_ok() {
                return true;
            }
        }
        false
    }

    /// Client for DNS over HTTPS and lookups. While our VPN is on it goes past the tunnel: the
    /// questions are about the provider's network, and they must work when the VPN does not.
    fn http_client(&self) -> reqwest::Client {
        let local_ip = self.outside_origin().local_ip;
        let mut cached = match self.http.lock() {
            Ok(c) => c,
            Err(broken) => broken.into_inner(),
        };
        match &*cached {
            Some((ip, client)) if *ip == local_ip => client.clone(),
            _ => {
                let client = reqwest::Client::builder()
                    .connect_timeout(CONNECT_TIMEOUT)
                    .timeout(REQUEST_TIMEOUT)
                    .user_agent(BROWSER_UA)
                    .local_address(local_ip.map(IpAddr::V4))
                    .no_proxy()
                    .build()
                    .unwrap_or_default();
                *cached = Some((local_ip, client.clone()));
                client
            }
        }
    }

    /// After the VPN starts: if no server answers through the proxy, tell "server is down"
    /// apart from "this protocol is filtered" (Section 7.2): a TCP server that accepts plain
    /// TCP connections but never completes the proxy handshake is most likely filtered by DPI.
    pub async fn diagnose_vpn(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        let Some(pings) = self.measure_pings(store).await else { return };
        let any_ok = pings.values().any(|p| p.is_some());
        let code = if any_ok {
            None
        } else if self.clock_is_wrong().await {
            Some("clock_wrong".to_string())
        } else {
            let vault = store.load_vpn_vault().await.unwrap_or_default();
            let mut tcp_reachable = false;
            for srv in vault.servers.iter().take(4) {
                let label = srv.protocol.protocol_label();
                let tcp_based = !matches!(label, "Hysteria2" | "TUIC" | "WireGuard");
                if !tcp_based {
                    continue;
                }
                let host = srv.host.trim_matches(|c| c == '[' || c == ']').to_string();
                if self.tcp_reachable_outside_tunnel(&host, srv.port).await {
                    tcp_reachable = true;
                    break;
                }
            }
            Some(if tcp_reachable { "protocol_blocked" } else { "server_unreachable" }.to_string())
        };
        let changed = {
            let mut st = store.status.write().await;
            if !st.vpn_on {
                return;
            }
            let keep_other = st.vpn_error.as_deref().is_some_and(|c| !VPN_VERDICTS.contains(&c));
            if keep_other {
                false
            } else {
                let changed = st.vpn_error != code;
                st.vpn_error = code.clone();
                changed
            }
        };
        if changed {
            if let Some(c) = &code {
                store.log_redacted("warn", &format!("VPN has no connection: {c}")).await;
            }
            store.broadcast_status().await;
        }
    }

    /// ISP/router resolvers of the active adapters, excluding our own safe servers.
    fn isp_resolvers(&self) -> Vec<IpAddr> {
        let adapters = self.adapters.lock().map(|a| a.clone()).unwrap_or_default();
        let mut out: Vec<IpAddr> = Vec::new();
        // Prefer the pre-Safe-DNS snapshot when we changed the adapter.
        if let Ok(Some(snap)) = reopen_core::dns::load_snapshot(&self.paths.dns_snapshot_file()) {
            for a in &snap.adapters {
                if !a.ipv4_dhcp {
                    out.extend(a.ipv4_servers.iter().filter_map(|s| s.parse::<IpAddr>().ok()));
                }
            }
        }
        for a in &adapters {
            out.extend(a.dhcp_v4.iter().copied());
            out.extend(a.isp_resolvers_v4());
        }
        out.retain(|ip| !adapters::is_safe_dns(&[ip.to_string()]));
        // The order matters: the first adapter is the one in use.
        let mut seen = BTreeSet::new();
        out.retain(|ip| seen.insert(*ip));
        out
    }

    // ------------------------------------------------------------------ background ticks

    /// Called every few seconds: restarts crashed children with backoff (Section 5.7).
    pub async fn health_tick(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        if !self.live {
            return;
        }
        let mut crashed = Vec::new();
        let restart_due = {
            // A long reconcile holds the lock; just check again on the next tick.
            let Ok(mut rt) = self.rt.try_lock() else { return };
            if self.is_shutting_down() {
                return;
            }
            let rt = &mut *rt;
            let mut due = false;
            for (name, code, child) in
                [("bypass", "winws2_crashed", &mut rt.winws2), ("vpn", "vpn_crashed", &mut rt.singbox)]
            {
                // Crash counters reset only after a child stayed up for a while (Section 5.7).
                if child.process.is_some() && child.started.is_some_and(|t| t.elapsed() >= STABLE_AFTER) {
                    child.backoff.record_stable();
                    child.started = None;
                }
                if let Some(exit) = child.process.as_mut().and_then(|p| p.exit_code()) {
                    let tail = child.process.take().map(|p| p.tail().join(" | ")).unwrap_or_default();
                    let tail = reopen_core::redact::redact_secrets(&tail, &[]);
                    tracing::warn!("{name} engine exited with {exit}: {tail}");
                    child.failed(code, false);
                    if child.error.is_some() {
                        crashed.push(name);
                    }
                }
                due |= child.process.is_none() && child.retry_at.is_some() && child.retry_is_due();
            }
            due
        };
        for name in &crashed {
            store.log_redacted("error", &format!("{name} engine keeps crashing")).await;
        }
        // Also shows the error of a crashed one.
        if restart_due || !crashed.is_empty() {
            self.reconcile(store).await;
        }
    }

    /// Daily signed catalog update from untrusted mirrors (Sections 6.7, 12). The verified file is
    /// cached and takes effect on the next service start (normally the next boot).
    pub async fn update_catalog(&self, store: &Arc<ServiceStateStore>) {
        if !self.live {
            return;
        }
        let Some(key) = catalog_pubkey() else { return };
        let client = self.http_client();
        let Ok(cat) = reopen_core::updater::fetch_verified_service_catalog(
            &client,
            reopen_core::updater::DEFAULT_CATALOG_MIRRORS,
            &key,
        )
        .await
        else {
            return;
        };
        if cat.version <= self.catalog.version {
            return;
        }
        // Re-download the exact verified bytes from the first mirror that serves them.
        for base in reopen_core::updater::DEFAULT_CATALOG_MIRRORS {
            let base = base.trim_end_matches('/');
            let (Ok(p), Ok(sg)) = (
                client.get(format!("{base}/services.json")).send().await,
                client.get(format!("{base}/services.json.sig")).send().await,
            ) else {
                continue;
            };
            let (Ok(payload), Ok(sig)) = (p.bytes().await, sg.text().await) else { continue };
            if reopen_core::integrity::verify_catalog_signature(&key, &payload, &sig).is_err() {
                continue;
            }
            let dir = self.paths.data_dir.join("catalog");
            if std::fs::create_dir_all(&dir).is_ok()
                && std::fs::write(dir.join("services.json"), &payload).is_ok()
                && std::fs::write(dir.join("services.json.sig"), sig.as_bytes()).is_ok()
            {
                store
                    .log_redacted("info", &format!("Catalog {} downloaded; applies after restart", cat.version))
                    .await;
            }
            break;
        }
    }

    pub async fn snapshot_tail(&self) -> Vec<String> {
        let rt = self.rt.lock().await;
        let mut out = Vec::new();
        if let Some(p) = rt.winws2.process.as_ref() {
            out.extend(p.tail().into_iter().map(|l| format!("[winws2] {l}")));
        }
        if let Some(p) = rt.singbox.process.as_ref() {
            out.extend(p.tail().into_iter().map(|l| format!("[sing-box] {l}")));
        }
        out
    }

    /// For diagnostics: a redacted description of the running config.
    pub async fn running_summary(&self) -> String {
        let rt = self.rt.lock().await;
        format!(
            "winws2_running={} profiles={} dns_applied={} vpn_running={} tun_ifidx={:?} network={}",
            rt.winws2.process.is_some(),
            rt.winws2.config.lines().filter(|a| a.starts_with("--new")).count()
                + usize::from(!rt.winws2.config.is_empty()),
            safe_dns::is_applied(&self.paths.dns_snapshot_file()),
            rt.singbox.process.is_some(),
            self.tun_ifidx(),
            self.describe_adapters(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{derive_services, ScanResult, UserPrefs};
    use reopen_core::scanner::rank_candidate_strategies;

    fn dev_paths() -> Option<Paths> {
        let install_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()?
            .parent()?
            .join("resources")
            .join("bin");
        if !install_dir.join("winws2").join("winws2.exe").exists() {
            return None;
        }
        Some(Paths {
            install_dir,
            data_dir: std::env::temp_dir().join(format!("reopen-engine-test-{}", std::process::id())),
        })
    }

    fn status_for(engine: &Engine, country: &str) -> SystemStatus {
        let mut st = crate::pipe_server::ServiceStateStore::new()
            .status
            .try_read()
            .unwrap()
            .clone();
        st.settings.country_override = Some(country.into());
        st.network.country_code = country.into();
        st.services = derive_services(&engine.catalog, country, &UserPrefs::default(), None);
        st.bypass_on = true;
        st
    }

    #[test]
    fn ru_preferred_strategies_exist_and_come_first() {
        let engine = Engine::new(Paths::for_tests("ru-pref"), false);
        for id in RU_PREFERRED {
            assert!(engine.strategy(id).is_some(), "{id} missing from strategies.json");
        }
        let top: Vec<String> = RU_PREFERRED.iter().map(|s| s.to_string()).collect();
        let ranked = rank_candidate_strategies(&engine.strategies.strategies, "tls", None, &top, false);
        assert_eq!(ranked[0].id, RU_PREFERRED[0]);
        assert_eq!(ranked[1].id, RU_PREFERRED[1]);
    }

    #[test]
    fn production_args_cover_services_and_voice_and_pass_allowlist() {
        let Some(paths) = dev_paths() else {
            eprintln!("resources/bin not fetched — skipping (run resources/fetch.ps1)");
            return;
        };
        let engine = Engine::new(paths, false);
        // Vietnam: Steam etc., no voice profiles.
        let vn = status_for(&engine, "VN");
        let guesses = engine.guesses(&PersistedState::default());
        let limits = CaptureLimits::default();
        let args = engine.build_winws2_args(&vn, &guesses, limits, &[]).unwrap().unwrap();
        eprintln!("VN ARGS:\n{}", args.join("\n"));
        assert!(args.iter().any(|a| a.starts_with("--hostlist=")));
        assert!(!args.iter().any(|a| a == "--filter-l7=discord"));
        let hl = std::fs::read_to_string(engine.paths.hostlists_dir().join("profile-0.txt")).unwrap();
        assert!(hl.lines().any(|l| l == "steampowered.com"));
        // Russia: Discord + messengers -> Discord voice and STUN profiles.
        let ru = status_for(&engine, "RU");
        let limits = CaptureLimits { tun_ifidx: Some(42), probe_ports: Some(PROBE_PORTS) };
        let args = engine
            .build_winws2_args(&ru, &guesses, limits, &["203.0.113.7".parse().unwrap()])
            .unwrap()
            .unwrap();
        assert!(args.iter().any(|a| a == "--filter-l7=discord"));
        assert!(args.iter().any(|a| a == "--filter-l7=stun"));
        assert!(args.iter().any(|a| a.contains("ifIdx != 42")));
        assert!(args.iter().any(|a| a.starts_with("--ipset-exclude-ip=203.0.113.7")));
        let _ = std::fs::remove_dir_all(&engine.paths.data_dir);
    }

    #[test]
    fn unchecked_services_start_with_what_works_nearby() {
        let engine = Engine::new(Paths::for_tests("guesses"), false);
        let mut p = PersistedState::default();
        let of = |p: &PersistedState, id: &str| {
            engine.guesses(p).for_service(engine.service(id).unwrap()).to_string()
        };
        // Nothing known: the favourites of the country, and the mildest strategy elsewhere.
        p.settings.country_override = Some("RU".into());
        assert_eq!(of(&p, "youtube"), RU_PREFERRED[0]);
        p.settings.country_override = Some("VN".into());
        assert_eq!(of(&p, "steam"), engine.default_tls_strategy().id);
        // Known: the same infrastructure first, then whatever opens most services.
        let ok = |s: &str| ScanResult {
            state: ServiceState::Ok,
            strategy_id: Some(s.into()),
            classification: None,
            dns_blocked: false,
            checked_at: chrono::Utc::now(),
        };
        let meta: Vec<&str> = engine
            .catalog
            .services
            .iter()
            .filter(|s| s.infra_group == engine.service("facebook").unwrap().infra_group)
            .map(|s| s.id.as_str())
            .collect();
        assert!(meta.len() > 1, "{meta:?}");
        let other = meta.iter().find(|id| **id != "facebook").unwrap();
        let results = &mut p.profile_mut().results;
        results.insert("facebook".into(), ok("tls-t2-fake-badseq"));
        results.insert("steam".into(), ok("tls-t0-multisplit-2"));
        results.insert("reddit".into(), ok("tls-t0-multisplit-2"));
        assert_eq!(of(&p, other), "tls-t2-fake-badseq");
        assert_eq!(of(&p, "medium"), "tls-t0-multisplit-2");
        // A strategy that a newer version no longer has is not used.
        p.profile_mut().results.values_mut().for_each(|r| r.strategy_id = Some("gone".into()));
        assert_eq!(of(&p, "medium"), engine.default_tls_strategy().id);
    }

    #[tokio::test]
    async fn a_stop_button_wakes_those_who_wait_and_those_who_come_later() {
        let button = Arc::new(StopButton::default());
        let waiting = {
            let button = Arc::clone(&button);
            tokio::spawn(async move { button.pressed().await })
        };
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        button.press();
        let soon = Duration::from_secs(1);
        tokio::time::timeout(soon, waiting).await.unwrap().unwrap();
        tokio::time::timeout(soon, button.pressed()).await.unwrap();
        button.reset();
        assert!(tokio::time::timeout(Duration::from_millis(20), button.pressed()).await.is_err());
    }

    #[test]
    fn a_failed_configuration_waits_and_another_one_does_not() {
        let mut child = Child { config: "a".into(), ..Default::default() };
        child.failed("driver_failed", true);
        assert_eq!(child.error.as_deref(), Some("driver_failed"));
        assert!(!child.may_start("a"));
        assert!(child.may_start("b"));
        child.reset();
        assert!(child.may_start("a") && child.error.is_none());
        // A crash is reported only when the quick restarts did not help.
        for _ in 0..3 {
            child.failed("winws2_crashed", false);
            assert_eq!(child.error, None);
        }
        child.failed("winws2_crashed", false);
        assert!(child.error.is_some() && child.retry_at.is_some());
    }
}
