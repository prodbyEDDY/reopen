//! The real work of ReopenService: runs `winws2` (bypass) and `sing-box` (VPN), applies and
//! restores Safe DNS, scans services and picks strategies, auto-checks and game mode.
//!
//! Design: every RPC that changes the desired state updates `SystemStatus`/`PersistedState`
//! and then calls [`Engine::reconcile`], which brings the running processes and DNS in line
//! with the desired state. All long operations run without holding the status lock.

use crate::dnsprobe::{self, DnsAnswer};
use crate::netcfg::{self, AdapterInfo, SystemDnsRunner};
use crate::paths::Paths;
use crate::pipe_server::ServiceStateStore;
use crate::procs::ManagedProcess;
use crate::state::{ProfileRecord, ScanResult};
use crate::supervisor::{AutoCheckTracker, RestartBackoff};
use chrono::Utc;
use reopen_core::catalog::{CatalogService, ServiceCatalog};
use reopen_core::dns::{
    load_snapshot, plan_apply_safe_dns, plan_restore_dns, save_snapshot, DnsCommandRunner,
    SAFE_DNS_IPV4,
};
use reopen_core::integrity::verify_winws2_bundle;
use reopen_core::probe::{
    detect_network_isp, probe_http_download, probe_tcp, resolve_doh, HttpDownloadResult,
    DEFAULT_DOH_ENDPOINTS,
};
use reopen_core::scanner::{pick_best_strategy, rank_candidate_strategies, MIN_VERIFICATION_BYTES};
use reopen_core::singbox::{
    enforce_mutual_domain_exclusion, generate_ephemeral_probe_config, generate_singbox_config,
    SingboxGenOptions, TUN_INTERFACE_NAME,
};
use reopen_core::strategy::{
    compile_production_args, compile_scan_worker_args, write_hostlist_file, ServiceProfileInput,
    StrategyCatalog, StrategySpec,
};
use reopen_ipc::{
    BlockClassification, DnsMode, ScanDepth, ScanScope, ServiceEvent, ServiceRoute, ServiceState,
    SystemStatus,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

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
const BROWSER_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const SCAN_CONCURRENCY: usize = 3;
/// IPs in one scan worker filter (each costs ~50 chars of the WinDivert filter; spec 5.5).
const MAX_WORKER_IPS: usize = 12;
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
/// Time to spend looking for a working strategy per service.
const FAST_SCAN_BUDGET: Duration = Duration::from_secs(90);
const DEEP_SCAN_BUDGET: Duration = Duration::from_secs(300);
/// A child must stay up this long before its crash counter is reset (Section 5.7).
const STABLE_AFTER: Duration = Duration::from_secs(60);
/// Control hosts for the "is there internet at all" preflight (neutral, foreign).
const CONTROL_URLS: &[&str] = &[
    "https://speed.cloudflare.com/__down?bytes=131072",
    "https://www.microsoft.com/robots.txt",
];
/// Domestic RU hosts used to recognise the mobile "whitelist only" regime.
const RU_WHITELIST_URLS: &[&str] = &["https://ya.ru/", "https://www.gosuslugi.ru/"];
/// Network info endpoints (country / ISP / ASN). Mentioned in PRIVACY.md.
const ISP_ENDPOINTS: &[&str] = &["https://ipwho.is/", "https://ipinfo.io/json"];

#[derive(Default)]
struct Runtime {
    winws2: Option<ManagedProcess>,
    winws2_args: Vec<String>,
    winws2_backoff: RestartBackoff,
    winws2_retry_at: Option<Instant>,
    singbox: Option<ManagedProcess>,
    singbox_config: String,
    singbox_backoff: RestartBackoff,
    singbox_retry_at: Option<Instant>,
    dns_applied: bool,
    wintun_ifidx: Option<u32>,
    vpn_server_ips: Vec<IpAddr>,
    winws2_started: Option<Instant>,
    singbox_started: Option<Instant>,
    /// After a Safe DNS failure: don't retry before this moment.
    dns_retry_at: Option<Instant>,
    /// (hash of server hosts, resolved IPs) — avoids re-resolving on every reconcile.
    vpn_ip_cache: Option<(u64, Vec<IpAddr>)>,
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
    ip_locks: std::sync::Mutex<BTreeSet<IpAddr>>,
    auto_check: std::sync::Mutex<AutoCheckTracker>,
    last_auto_check: std::sync::Mutex<Option<Instant>>,
    adapters: std::sync::Mutex<Vec<AdapterInfo>>,
    /// Set on service stop: no reconcile may start anything or touch DNS any more.
    shutting_down: std::sync::atomic::AtomicBool,
    /// PIDs of scan workers / probe sing-box (not conflicts).
    worker_pids: std::sync::Mutex<BTreeSet<u32>>,
    /// Anti-cheat the user chose to ignore ("turn bypass on anyway"), until it exits.
    game_override: std::sync::Mutex<Option<String>>,
    bin_cache: std::sync::Mutex<BinCache>,
    last_child_pids: std::sync::Mutex<Vec<u32>>,
}

/// Something that the scanner probes: a catalog service or a user domain.
#[derive(Debug, Clone)]
struct ScanTarget {
    id: String,
    is_custom: bool,
    infra_group: String,
    endpoints: Vec<String>,
    /// Catalog says only VPN helps (ip/geo block) or the user routed it to VPN.
    vpn_route: bool,
    /// Below this download speed the service counts as throttled (catalog `throttleKbps`).
    throttle_kbps: Option<u32>,
}

#[derive(Debug, Clone)]
struct Resolved {
    /// host -> IPv4 (preferred) or IPv6 addresses from DoH
    by_host: BTreeMap<String, Vec<IpAddr>>,
    all: Vec<IpAddr>,
}

fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
}

fn dl_ok(r: &HttpDownloadResult) -> bool {
    r.status.is_some() && !r.stalled_after_initial_bytes
}

fn is_geo_block(r: &HttpDownloadResult) -> bool {
    matches!(r.status, Some(451)) || (matches!(r.status, Some(403)) && r.geo_block_body_hint)
}

/// Throttled = the biggest download (>= 64 KB, enough to measure) is slower than the
/// catalog threshold for this service (`throttleKbps`, Section 5.3 #5).
fn is_throttled(t: &ScanTarget, res: &[HttpDownloadResult]) -> bool {
    let Some(th) = t.throttle_kbps else { return false };
    res.iter()
        .filter(|r| r.bytes_read >= 64 * 1024)
        .filter_map(|r| r.throughput_kbps)
        .max()
        .map(|kbps| kbps < th)
        .unwrap_or(false)
}

/// TLS fingerprints used by the scanner (Section 5.3 #3 and #7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TlsVer {
    /// What modern Chrome/Edge send: TLS 1.3 with a post-quantum X25519MLKEM768 key share.
    /// The ClientHello is ~1.8 KB and does not fit in one packet — DPI treats it differently.
    Chrome,
    /// Classic small TLS 1.3 ClientHello (X25519 / P-256 only).
    V13,
    /// TLS 1.2 only.
    V12,
}

fn tls_config(tls: TlsVer) -> Option<rustls::ClientConfig> {
    use rustls::crypto::aws_lc_rs;
    let mut provider = aws_lc_rs::default_provider();
    if tls != TlsVer::Chrome {
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    }
    let versions: &[&rustls::SupportedProtocolVersion] = match tls {
        TlsVer::V12 => &[&rustls::version::TLS12],
        _ => &[&rustls::version::TLS13],
    };
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(provider))
        .with_protocol_versions(versions)
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    if tls == TlsVer::Chrome {
        // Real Chrome sends ~1.8 KB (GREASE, ECH, padding), i.e. two TCP segments; rustls with
        // ML-KEM sends ~1.4 KB. Pad with extra ALPN ids (servers ignore unknown ones and pick
        // http/1.1) so the hello is split across segments like Chrome's.
        for i in 0..14 {
            cfg.alpn_protocols.push(format!("x-reopen-pad-{i:02}-0123456789abcd").into_bytes());
        }
    }
    Some(cfg)
}

fn probe_client(host: &str, addrs: &[IpAddr], tls: TlsVer) -> Option<reqwest::Client> {
    let sock: Vec<SocketAddr> = addrs.iter().map(|ip| SocketAddr::new(*ip, 443)).collect();
    let mut b = reqwest::Client::builder()
        .use_preconfigured_tls(tls_config(tls)?)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .pool_max_idle_per_host(0)
        .user_agent(BROWSER_UA)
        .no_proxy();
    if !sock.is_empty() {
        b = b.resolve_to_addrs(host, &sock);
    }
    b.build().ok()
}

fn plain_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent(BROWSER_UA)
        .no_proxy()
        .build()
        .unwrap_or_default()
}

/// Simple guard for the per-IP locks used to isolate parallel scan workers (Section 5.5).
struct IpGuard<'a> {
    engine: &'a Engine,
    ips: Vec<IpAddr>,
}

impl Drop for IpGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut set) = self.engine.ip_locks.lock() {
            for ip in &self.ips {
                set.remove(ip);
            }
        }
    }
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
            rt: Mutex::new(Runtime::default()),
            ip_locks: std::sync::Mutex::new(BTreeSet::new()),
            auto_check: std::sync::Mutex::new(AutoCheckTracker::default()),
            last_auto_check: std::sync::Mutex::new(None),
            adapters: std::sync::Mutex::new(Vec::new()),
            shutting_down: std::sync::atomic::AtomicBool::new(false),
            worker_pids: std::sync::Mutex::new(BTreeSet::new()),
            game_override: std::sync::Mutex::new(None),
            bin_cache: std::sync::Mutex::new(BinCache::default()),
            last_child_pids: std::sync::Mutex::new(Vec::new()),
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

    /// Lowest invasiveness, then best rank TLS strategy — used before the first scan.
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

    /// Called once when the service starts: crash recovery of DNS, binaries check,
    /// network detection, then bring up whatever was on before.
    pub async fn startup(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        if !self.live {
            return;
        }
        let _ = std::fs::create_dir_all(&self.paths.data_dir);
        let _ = std::fs::create_dir_all(self.paths.hostlists_dir());
        if self.restore_dns_snapshot().await {
            store
                .log_redacted("warn", "Restored DNS left over from an unclean shutdown")
                .await;
        }
        // Leftover VPN configs contain secrets; they are regenerated when needed.
        let _ = std::fs::remove_file(self.paths.singbox_config_file());
        let _ = std::fs::remove_file(self.paths.singbox_probe_config_file());
        let missing = tokio::task::spawn_blocking({
            let me = Arc::clone(self);
            move || me.missing_binaries()
        })
        .await
        .unwrap_or_default();
        {
            let mut st = store.status.write().await;
            st.missing_binaries = missing;
        }
        if self.is_shutting_down() {
            return;
        }
        self.refresh_network(store, true).await;
        self.reconcile(store).await;
    }

    /// Stops children and restores DNS (service stop, uninstall, reset).
    pub async fn shutdown(&self) {
        if !self.live {
            return;
        }
        // Flag first: any reconcile waiting for the lock will see it and do nothing.
        self.shutting_down.store(true, Ordering::SeqCst);
        let mut rt = self.rt.lock().await;
        if let Some(p) = rt.winws2.take() {
            p.kill().await;
        }
        if let Some(p) = rt.singbox.take() {
            p.kill().await;
        }
        rt.winws2_args.clear();
        rt.singbox_config.clear();
        let _ = std::fs::remove_file(self.paths.singbox_config_file());
        let _ = std::fs::remove_file(self.paths.singbox_probe_config_file());
        // Restore while still holding the lock, so nothing can re-apply Safe DNS afterwards.
        self.restore_dns_snapshot().await;
        rt.dns_applied = false;
    }

    // ------------------------------------------------------------------ network detection

    /// Detects adapters, network profile id, country and ISP. Returns `true` if the
    /// network profile changed.
    pub async fn refresh_network(self: &Arc<Self>, store: &Arc<ServiceStateStore>, force_isp: bool) -> bool {
        if !self.live {
            return false;
        }
        let adapters = tokio::task::spawn_blocking(netcfg::list_active_adapters)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
        let offline = adapters.is_empty();
        let (mac, ssid) = {
            let a = adapters.clone();
            tokio::task::spawn_blocking(move || netcfg::network_fingerprint(&a))
                .await
                .unwrap_or_default()
        };
        if let Ok(mut a) = self.adapters.lock() {
            *a = adapters;
        }
        let _ = ssid; // SSID needs Location permission and flips; the gateway MAC is enough.
        let mac_ok = !mac.is_empty() && !mac.trim_matches(|c| c == '0' || c == '-' || c == ':').is_empty();
        let profile_id = if mac_ok {
            reopen_core::profiles::compute_network_profile_id(&mac, "")
        } else {
            // ARP not populated yet (just woke up): keep the current profile instead of flipping.
            let cur = store.persisted.read().await.current_profile.clone();
            if cur.is_empty() { "unknown".to_string() } else { cur }
        };

        let changed = {
            let p = store.persisted.read().await;
            p.current_profile != profile_id
        };
        let need_isp = force_isp || changed || {
            let p = store.persisted.read().await;
            p.profile().map(|r| r.country_code.is_empty()).unwrap_or(true)
        };

        // With a full-tunnel VPN the lookup would return the VPN exit country.
        let full_tunnel = {
            let st = store.status.read().await;
            st.vpn_on && st.settings.vpn_scope == reopen_ipc::VpnScope::All
        };
        let mut isp_info = None;
        if need_isp && !offline && !full_tunnel {
            let client = plain_client();
            for ep in ISP_ENDPOINTS {
                let info = detect_network_isp(&client, ep).await;
                if info.detected_online && info.country_code.is_some() {
                    isp_info = Some(info);
                    break;
                }
            }
        }
        let locale = if isp_info.is_none() {
            tokio::task::spawn_blocking(netcfg::system_locale)
                .await
                .ok()
                .flatten()
        } else {
            None
        };

        let is_new;
        {
            let mut p = store.persisted.write().await;
            is_new = !p.profiles.contains_key(&profile_id);
            p.current_profile = profile_id.clone();
            let rec = p.profile_mut();
            if let Some(info) = &isp_info {
                rec.country_code = info.country_code.clone().unwrap_or_default();
                rec.isp = info.isp.clone();
                rec.asn = info.asn;
            } else if rec.country_code.is_empty() {
                rec.country_code = reopen_core::profiles::resolve_country(
                    None,
                    None,
                    None,
                    locale.as_deref(),
                );
            }
        }
        store
            .rebuild_view(|st| {
                st.offline = offline;
                st.network.is_new_network = is_new && changed && !st.first_run;
            })
            .await;
        store.persist().await;
        if changed {
            store
                .log_redacted("info", "Network profile changed")
                .await;
        }
        changed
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
        let st = store.status.read().await.clone();

        // ---------------- VPN (sing-box) first: winws2 needs the TUN index and server IPs.
        let mut vpn_error: Option<String> = None;
        let mut vpn_restarted = false;
        // During a scan the TUN would carry the probes and falsify results: pause the VPN.
        let want_vpn = st.vpn_on && st.vpn_configured && !st.scanning;
        if want_vpn {
            let cached = rt.vpn_ip_cache.clone();
            match self.build_singbox_config(store, &st, cached).await {
                Ok((cfg, server_ips, cache)) => {
                    rt.vpn_ip_cache = Some(cache);
                    let running = rt.singbox.as_mut().map(|p| p.is_running()).unwrap_or(false);
                    if !running || rt.singbox_config != cfg {
                        if let Some(p) = rt.singbox.take() {
                            p.kill().await;
                        }
                        vpn_restarted = true;
                        match self.start_singbox(&cfg).await {
                            Ok((proc_, ifidx)) => {
                                rt.singbox = Some(proc_);
                                rt.singbox_config = cfg;
                                rt.vpn_server_ips = server_ips;
                                rt.wintun_ifidx = ifidx;
                                rt.singbox_started = Some(Instant::now());
                                store.log_redacted("info", "VPN started").await;
                                let (e, s2) = (Arc::clone(self), Arc::clone(store));
                                tokio::spawn(async move {
                                    tokio::time::sleep(Duration::from_secs(2)).await;
                                    e.diagnose_vpn(&s2).await;
                                });
                            }
                            Err(code) => {
                                if let Some(d) = rt.singbox_backoff.record_crash() {
                                    rt.singbox_retry_at = Some(Instant::now() + d);
                                }
                                vpn_error = Some(code);
                            }
                        }
                    }
                }
                Err(code) => vpn_error = Some(code),
            }
        } else {
            if let Some(p) = rt.singbox.take() {
                p.kill().await;
                store.log_redacted("info", "VPN stopped").await;
            }
            rt.singbox_config.clear();
            rt.singbox_started = None;
            rt.wintun_ifidx = None;
            rt.vpn_server_ips.clear();
            if !st.vpn_on {
                rt.singbox_backoff.record_stable();
                rt.singbox_retry_at = None;
            }
            let _ = std::fs::remove_file(self.paths.singbox_config_file());
        }

        // ---------------- Bypass (winws2)
        let mut bypass_error: Option<String> = None;
        let want_bypass = st.bypass_on && st.game_pause_active.is_none() && !st.scanning;
        if want_bypass {
            match self.build_winws2_args(&st, rt.wintun_ifidx, &rt.vpn_server_ips) {
                Ok(Some(args)) => {
                    let running = rt.winws2.as_mut().map(|p| p.is_running()).unwrap_or(false);
                    if !running || rt.winws2_args != args {
                        if let Some(p) = rt.winws2.take() {
                            p.kill().await;
                        }
                        match self.start_winws2(&args, None, false).await {
                            Ok(p) => {
                                rt.winws2 = Some(p);
                                rt.winws2_args = args;
                                rt.winws2_started = Some(Instant::now());
                                store.log_redacted("info", "Bypass engine started").await;
                            }
                            Err(code) => {
                                // Retry later with backoff (AV holding a file, driver load hiccup).
                                if let Some(d) = rt.winws2_backoff.record_crash() {
                                    rt.winws2_retry_at = Some(Instant::now() + d);
                                }
                                bypass_error = Some(code);
                            }
                        }
                    }
                }
                Ok(None) => {
                    // Nothing to bypass (all services work directly or go through VPN).
                    if let Some(p) = rt.winws2.take() {
                        p.kill().await;
                    }
                    rt.winws2_args.clear();
                }
                Err(code) => bypass_error = Some(code),
            }
        } else {
            if let Some(p) = rt.winws2.take() {
                p.kill().await;
                if st.game_pause_active.is_some() {
                    tokio::task::spawn_blocking(netcfg::stop_windivert_driver).await.ok();
                }
                store.log_redacted("info", "Bypass engine stopped").await;
            }
            rt.winws2_args.clear();
            rt.winws2_started = None;
            if !st.bypass_on {
                rt.winws2_backoff.record_stable();
                rt.winws2_retry_at = None;
            }
        }

        // ---------------- Safe DNS
        let want_dns = st.bypass_on
            && match st.settings.dns_mode {
                DnsMode::Always => true,
                DnsMode::Off => false,
                DnsMode::Auto => self.dns_needed(store).await,
            };
        let dns_backoff = rt.dns_retry_at.map(|t| Instant::now() < t).unwrap_or(false);
        if want_dns && !rt.dns_applied && !dns_backoff {
            match self.apply_safe_dns().await {
                Ok(()) => {
                    rt.dns_applied = true;
                    rt.dns_retry_at = None;
                    store.log_redacted("info", "Safe DNS applied (IPv4 + IPv6)").await;
                }
                Err(e) => {
                    // Roll back whatever was changed and try again later, not on every click.
                    self.restore_dns_snapshot().await;
                    rt.dns_retry_at = Some(Instant::now() + Duration::from_secs(300));
                    store
                        .log_redacted("error", &format!("Safe DNS failed: {e}"))
                        .await;
                    if bypass_error.is_none() {
                        bypass_error = Some("dns_failed".into());
                    }
                }
            }
        } else if want_dns && !rt.dns_applied && dns_backoff {
            if bypass_error.is_none() {
                bypass_error = Some("dns_failed".into());
            }
        } else if !want_dns && rt.dns_applied {
            rt.dns_retry_at = None;
            self.restore_dns_snapshot().await;
            rt.dns_applied = false;
            store.log_redacted("info", "DNS restored").await;
        }
        drop(rt);

        let changed = {
            let mut s = store.status.write().await;
            // Connectivity verdicts from diagnose_vpn survive while the same VPN keeps running.
            let vpn_error = match (&vpn_error, s.vpn_error.as_deref()) {
                (None, Some(c))
                    if want_vpn && !vpn_restarted && (c == "protocol_blocked" || c == "server_unreachable") =>
                {
                    Some(c.to_string())
                }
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
        wintun_ifidx: Option<u32>,
        vpn_ips: &[IpAddr],
    ) -> Result<Option<Vec<String>>, String> {
        if self.winws2_missing() {
            return Err("binary_missing".into());
        }
        if !self.ensure_tls_rnd_preset() {
            return Err("integrity_failed".into());
        }
        let default_id = self.default_tls_strategy().id.clone();
        let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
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
            let sid = svc
                .strategy_id
                .clone()
                .filter(|id| self.strategy(id).is_some())
                .unwrap_or_else(|| default_id.clone());
            groups.entry(sid).or_default().extend(cat.domains.iter().cloned());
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
            let sid = cd
                .strategy_id
                .clone()
                .filter(|id| self.strategy(id).is_some())
                .unwrap_or_else(|| default_id.clone());
            groups.entry(sid).or_default().push(cd.domain.clone());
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
        if groups.is_empty() && !want_stun {
            return Ok(None);
        }

        let hl_dir = self.paths.hostlists_dir();
        let _ = std::fs::create_dir_all(&hl_dir);
        let mut profiles = Vec::new();
        for (idx, (sid, domains)) in groups.iter().enumerate() {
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
            wintun_ifidx,
        )
        .map(Some)
        .map_err(|_| "allowlist_rejected".to_string())
    }

    async fn start_winws2(
        &self,
        args: &[String],
        ready_wait: Option<Duration>,
        is_worker: bool,
    ) -> Result<ManagedProcess, String> {
        let bad = self.winws2_bad_files();
        if !bad.is_empty() {
            return Err("integrity_failed".into());
        }
        let exe = self.paths.winws2_exe();
        let mut p = ManagedProcess::spawn(
            &exe,
            args,
            &self.paths.winws2_dir(),
            #[cfg(windows)]
            self.job.as_ref(),
            Some(WINWS2_READY_MARKER),
        )
        .map_err(|_| "spawn_failed".to_string())?;
        if is_worker {
            if let Ok(mut w) = self.worker_pids.lock() {
                w.insert(p.pid);
            }
        }
        if !p.wait_ready(ready_wait.unwrap_or(Duration::from_millis(2500))).await {
            // Give the output readers a moment to collect the last lines before classifying.
            tokio::time::sleep(Duration::from_millis(250)).await;
            let tail = p.tail().join(" | ");
            tracing::warn!("winws2 exited during start: {tail}");
            let pid = p.pid;
            p.kill().await;
            self.forget_worker(pid);
            let lower = tail.to_ascii_lowercase();
            return Err(if lower.contains("windivert") || lower.contains("secure boot") {
                "driver_failed".into()
            } else {
                "winws2_exited".into()
            });
        }
        Ok(p)
    }

    fn forget_worker(&self, pid: u32) {
        if let Ok(mut w) = self.worker_pids.lock() {
            w.remove(&pid);
        }
    }

    async fn kill_worker(&self, p: ManagedProcess) {
        let pid = p.pid;
        p.kill().await;
        self.forget_worker(pid);
    }

    // ------------------------------------------------------------------ VPN

    async fn build_singbox_config(
        &self,
        store: &Arc<ServiceStateStore>,
        st: &SystemStatus,
        ip_cache: Option<(u64, Vec<IpAddr>)>,
    ) -> Result<(String, Vec<IpAddr>, (u64, Vec<IpAddr>)), String> {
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
        let ips = match ip_cache {
            Some((k, ips)) if k == key => ips,
            _ => {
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
                    if let Ok(v) = r {
                        ips.extend(v);
                    }
                }
                ips.sort();
                ips.dedup();
                ips.truncate(64);
                ips
            }
        };
        Ok((text, ips.clone(), (key, ips)))
    }

    async fn start_singbox(&self, config: &str) -> Result<(ManagedProcess, Option<u32>), String> {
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
        // Ready = the TUN adapter exists (Win32 lookup, no PowerShell); fail if the process dies.
        let mut ifidx = None;
        for _ in 0..40 {
            if !p.is_running() {
                break;
            }
            if let Some(i) = netcfg::interface_index_fast(TUN_INTERFACE_NAME) {
                ifidx = Some(i);
                break;
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        if !p.is_running() {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let tail = p.tail().join(" | ");
            tracing::warn!("sing-box exited during start: {}", reopen_core::redact::redact_secrets(&tail, &[]));
            p.kill().await;
            let _ = std::fs::remove_file(&cfg_path);
            return Err("vpn_start_failed".into());
        }
        Ok((p, ifidx))
    }

    /// Measures latency of every server with a short-lived sing-box that exposes a
    /// 127.0.0.1 SOCKS inbound routed per server (no TUN, no persistent port — D-008).
    pub async fn measure_pings(&self, store: &Arc<ServiceStateStore>) -> Option<BTreeMap<String, Option<u32>>> {
        if !self.live || !self.paths.singbox_exe().exists() {
            return None;
        }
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
        if let Ok(mut w) = self.worker_pids.lock() {
            w.insert(p.pid);
        }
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
            let pid = p.pid;
            p.kill().await;
            self.forget_worker(pid);
            let _ = std::fs::remove_file(&path);
            return None;
        }
        let mut pings: BTreeMap<String, Option<u32>> = BTreeMap::new();
        for srv in &vault.servers {
            let proxy = reqwest::Proxy::all(format!(
                "socks5h://{}:{}@127.0.0.1:{port}",
                srv.id,
                reopen_core::singbox::PROBE_SOCKS_PASSWORD
            ));
            let Ok(proxy) = proxy else { continue };
            let client = reqwest::Client::builder()
                .proxy(proxy)
                .timeout(Duration::from_secs(5))
                .build();
            let Ok(client) = client else { continue };
            // First request warms the connection up, the second is measured.
            let _ = client.get("https://www.gstatic.com/generate_204").send().await;
            let started = Instant::now();
            let ok = client
                .get("https://www.gstatic.com/generate_204")
                .send()
                .await
                .map(|r| r.status().as_u16() < 500)
                .unwrap_or(false);
            pings.insert(
                srv.id.clone(),
                ok.then(|| started.elapsed().as_millis() as u32),
            );
        }
        let pid = p.pid;
        p.kill().await;
        self.forget_worker(pid);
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

    /// TCP connect bound to the physical adapter's IPv4 so it does not go through our own TUN
    /// (strong host model: the source address selects the interface).
    async fn tcp_reachable_outside_tunnel(&self, host: &str, port: u16) -> bool {
        let local = self
            .adapters
            .lock()
            .ok()
            .and_then(|a| a.iter().find_map(|x| x.ip4.parse::<std::net::Ipv4Addr>().ok()));
        let targets: Vec<SocketAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
                .await
                .ok()
                .and_then(|r| r.ok())
                .map(|it| it.filter(|a| a.is_ipv4()).take(2).collect())
                .unwrap_or_default(),
        };
        for target in targets {
            let Ok(sock) = tokio::net::TcpSocket::new_v4() else { continue };
            if let Some(l) = local {
                if sock.bind(SocketAddr::new(IpAddr::V4(l), 0)).is_err() {
                    continue;
                }
            }
            if let Ok(Ok(_)) = tokio::time::timeout(CONNECT_TIMEOUT, sock.connect(target)).await {
                return true;
            }
        }
        false
    }

    /// After the VPN starts: if no server answers through the proxy, tell "server is down"
    /// apart from "this protocol is filtered" (Section 7.2): a TCP server that accepts plain
    /// TCP connections but never completes the proxy handshake is most likely filtered by DPI.
    pub async fn diagnose_vpn(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        let Some(pings) = self.measure_pings(store).await else { return };
        let any_ok = pings.values().any(|p| p.is_some());
        let code = if any_ok {
            None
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
            let keep_other = st
                .vpn_error
                .as_deref()
                .map(|c| c != "protocol_blocked" && c != "server_unreachable")
                .unwrap_or(false);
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

    // ------------------------------------------------------------------ DNS

    /// Applies Safe DNS. The snapshot is written (marked applied) BEFORE any change, and an
    /// existing applied snapshot is never overwritten, so the user's original DNS can't be lost
    /// even if we crash or fail half-way. IPv6 / DoH-template failures are not fatal (adapters
    /// with IPv6 unbound). On an IPv4 failure the caller rolls back with `restore_dns_snapshot`.
    async fn apply_safe_dns(&self) -> Result<(), String> {
        let adapters = tokio::task::spawn_blocking(netcfg::list_active_adapters)
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        if adapters.is_empty() {
            return Err("no active adapters".into());
        }
        if let Ok(mut a) = self.adapters.lock() {
            *a = adapters.clone();
        }
        let path = self.paths.dns_snapshot_file();
        let snap = match load_snapshot(&path) {
            Ok(Some(existing)) if existing.applied_safe_dns => {
                // Keep the original; add adapters that appeared since (new Wi-Fi/cable).
                let mut merged = existing;
                let fresh = netcfg::snapshot_from_adapters(&adapters);
                for a in fresh.adapters {
                    if !merged.adapters.iter().any(|m| m.name == a.name) {
                        merged.adapters.push(a);
                    }
                }
                merged
            }
            _ => {
                let mut snap = netcfg::snapshot_from_adapters(&adapters);
                snap.applied_safe_dns = true;
                snap
            }
        };
        save_snapshot(&path, &snap).map_err(|e| e.to_string())?;
        // Only touch adapters that are active now.
        let mut active = snap.clone();
        active.adapters.retain(|a| adapters.iter().any(|x| x.name == a.name));
        let plan = plan_apply_safe_dns(&active, true);
        tokio::task::spawn_blocking(move || {
            let runner = SystemDnsRunner;
            for cmd in &plan {
                if let Err(e) = runner.run(cmd) {
                    let non_fatal = cmd.args.iter().any(|a| a == "ipv6" || a == "encryption");
                    if non_fatal {
                        tracing::warn!("Safe DNS: non-fatal step failed: {e}");
                        continue;
                    }
                    return Err(e.to_string());
                }
            }
            Ok::<(), String>(())
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Restores the snapshot. Adapters whose restore failed stay in the snapshot so the next
    /// start retries them; the file is removed only when everything was restored.
    async fn restore_dns_snapshot(&self) -> bool {
        let path = self.paths.dns_snapshot_file();
        let Ok(Some(snap)) = load_snapshot(&path) else { return false };
        if !snap.applied_safe_dns {
            let _ = std::fs::remove_file(&path);
            return false;
        }
        let snap_for_task = snap.clone();
        let failed: Vec<String> = tokio::task::spawn_blocking(move || {
            let runner = SystemDnsRunner;
            let mut failed = Vec::new();
            for adapter in &snap_for_task.adapters {
                let one = reopen_core::dns::DnsSnapshot {
                    captured_at: snap_for_task.captured_at,
                    applied_safe_dns: true,
                    adapters: vec![adapter.clone()],
                };
                let ok = plan_restore_dns(&one)
                    .iter()
                    .filter(|c| c.program != "ipconfig")
                    .all(|c| runner.run(c).is_ok());
                if !ok {
                    failed.push(adapter.name.clone());
                }
            }
            let _ = runner.run(&reopen_core::dns::SystemCommandSpec {
                program: "ipconfig".into(),
                args: vec!["/flushdns".into()],
            });
            failed
        })
        .await
        .unwrap_or_default();
        if failed.is_empty() {
            let _ = std::fs::remove_file(&path);
        } else {
            let mut rest = snap;
            rest.adapters.retain(|a| failed.contains(&a.name));
            let _ = save_snapshot(&path, &rest);
            tracing::warn!("DNS restore incomplete for {} adapter(s); will retry on next start", failed.len());
        }
        true
    }

    /// ISP/router resolvers of the active adapters, excluding our own safe servers.
    fn isp_resolvers(&self) -> Vec<IpAddr> {
        let adapters = self.adapters.lock().map(|a| a.clone()).unwrap_or_default();
        let mut out: Vec<IpAddr> = Vec::new();
        // Prefer the pre-Safe-DNS snapshot when we changed the adapter.
        if let Ok(Some(snap)) = load_snapshot(&self.paths.dns_snapshot_file()) {
            for a in &snap.adapters {
                if !a.ipv4_dhcp {
                    out.extend(a.ipv4_servers.iter().filter_map(|s| s.parse::<IpAddr>().ok()));
                }
            }
        }
        for a in &adapters {
            let dhcp: Vec<IpAddr> = a
                .v4dhcp
                .split([',', ' '])
                .filter_map(|s| s.trim().parse().ok())
                .collect();
            out.extend(dhcp);
            out.extend(a.isp_resolvers_v4());
        }
        out.retain(|ip| !SAFE_DNS_IPV4.iter().any(|s| s.parse::<IpAddr>().ok() == Some(*ip)));
        out.sort();
        out.dedup();
        out
    }

    // ------------------------------------------------------------------ scanning

    fn targets_for(&self, st: &SystemStatus, scope: ScanScope, service_id: Option<&str>) -> Vec<ScanTarget> {
        let country = st
            .settings
            .country_override
            .clone()
            .unwrap_or_else(|| st.network.country_code.clone());
        let mut out = Vec::new();
        let mk = |svc: &CatalogService, route: ServiceRoute| ScanTarget {
            id: svc.id.clone(),
            is_custom: false,
            // "standalone" is a marker, not a shared infrastructure (Section 6.3).
            infra_group: if svc.infra_group == "standalone" || svc.infra_group.is_empty() {
                format!("standalone:{}", svc.id)
            } else {
                svc.infra_group.clone()
            },
            endpoints: svc.test_endpoints.clone(),
            vpn_route: route == ServiceRoute::Vpn || svc.is_vpn_only_for(&country),
            throttle_kbps: svc.throttle_kbps,
        };
        match scope {
            ScanScope::Single => {
                if let Some(id) = service_id {
                    if let Some(domain) = id.strip_prefix("domain:") {
                        if let Some(cd) = st.custom_domains.iter().find(|d| d.domain == domain) {
                            out.push(ScanTarget {
                                id: cd.domain.clone(),
                                is_custom: true,
                                infra_group: format!("custom:{}", cd.domain),
                                endpoints: vec![format!("https://{}/", cd.domain)],
                                vpn_route: cd.route == ServiceRoute::Vpn,
                                throttle_kbps: None,
                            });
                        }
                    } else if let (Some(svc), Some(rs)) = (self.service(id), st.services.get(id)) {
                        out.push(mk(svc, rs.route));
                    }
                }
            }
            ScanScope::Fast | ScanScope::Full => {
                for rs in st.services.values() {
                    let Some(svc) = self.service(&rs.id) else { continue };
                    if !svc.regions.contains_key(&country) || !rs.enabled || rs.route == ServiceRoute::Direct {
                        continue;
                    }
                    if scope == ScanScope::Fast && !rs.pinned {
                        continue;
                    }
                    out.push(mk(svc, rs.route));
                }
                for cd in &st.custom_domains {
                    if !cd.enabled || cd.route == ServiceRoute::Direct {
                        continue;
                    }
                    out.push(ScanTarget {
                        id: cd.domain.clone(),
                        is_custom: true,
                        infra_group: format!("custom:{}", cd.domain),
                        endpoints: vec![format!("https://{}/", cd.domain)],
                        vpn_route: cd.route == ServiceRoute::Vpn,
                        throttle_kbps: None,
                    });
                }
            }
        }
        // Pinned first (by pinRank), so the home screen fills in quickly.
        out.sort_by_key(|t| {
            let rank = self
                .service(&t.id)
                .and_then(|s| s.pin_rank_for(&country))
                .unwrap_or(1000);
            (rank, t.infra_group.clone(), t.id.clone())
        });
        out
    }

    async fn resolve_target(&self, client: &reqwest::Client, t: &ScanTarget) -> Resolved {
        let mut by_host = BTreeMap::new();
        let mut all = Vec::new();
        let mut hosts: Vec<String> = t.endpoints.iter().filter_map(|u| host_of(u)).collect();
        hosts.dedup();
        for h in hosts {
            let mut ips = resolve_doh(client, &h, DEFAULT_DOH_ENDPOINTS).await;
            if ips.is_empty() {
                if let Ok(Ok(addrs)) =
                    tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((h.as_str(), 443))).await
                {
                    ips = addrs.map(|a| a.ip()).collect();
                }
            }
            let v4: Vec<IpAddr> = ips.iter().copied().filter(|i| i.is_ipv4()).collect();
            let pick: Vec<IpAddr> = if v4.is_empty() { ips.clone() } else { v4 };
            let pick: Vec<IpAddr> = pick.into_iter().take(3).collect();
            by_host.insert(h, pick);
        }
        // The worker's WinDivert filter must cover exactly the addresses the probes use.
        let budget = (MAX_WORKER_IPS / by_host.len().max(1)).max(1);
        for ips in by_host.values_mut() {
            ips.truncate(budget);
            all.extend(ips.iter().copied());
        }
        all.sort();
        all.dedup();
        all.truncate(MAX_WORKER_IPS);
        Resolved { by_host, all }
    }

    async fn lock_ips(&self, ips: &[IpAddr]) -> IpGuard<'_> {
        loop {
            {
                let mut set = self.ip_locks.lock().unwrap();
                if ips.iter().all(|ip| !set.contains(ip)) {
                    set.extend(ips.iter().copied());
                    return IpGuard {
                        engine: self,
                        ips: ips.to_vec(),
                    };
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    /// Downloads every endpoint once with the given TLS version. Returns per-endpoint results.
    async fn probe_endpoints(&self, t: &ScanTarget, r: &Resolved, tls: TlsVer) -> Vec<HttpDownloadResult> {
        let mut out = Vec::new();
        for url in &t.endpoints {
            let Some(host) = host_of(url) else { continue };
            let ips = r.by_host.get(&host).cloned().unwrap_or_default();
            let Some(client) = probe_client(&host, &ips, tls) else { continue };
            let res = probe_http_download(&client, url, MIN_VERIFICATION_BYTES, REQUEST_TIMEOUT).await;
            let ok = dl_ok(&res);
            out.push(res);
            if !ok {
                break; // fail fast
            }
        }
        out
    }

    /// Strategy passes if every endpoint works with a Chrome-like hello, a classic TLS 1.3 hello
    /// and TLS 1.2, twice in a row (Sections 5.3 #7 and 5.4); a throttled service must also
    /// reach its catalog speed threshold.
    async fn verify_through_bypass(&self, t: &ScanTarget, r: &Resolved) -> Option<u32> {
        let started = Instant::now();
        for round in 0..2 {
            let variants: &[TlsVer] = if round == 0 {
                &[TlsVer::Chrome, TlsVer::V13, TlsVer::V12]
            } else {
                &[TlsVer::Chrome, TlsVer::V12]
            };
            for &tls in variants {
                let res = self.probe_endpoints(t, r, tls).await;
                if res.len() != t.endpoints.len() || !res.iter().all(dl_ok) {
                    return None;
                }
                if tls == TlsVer::Chrome && is_throttled(t, &res) {
                    return None;
                }
            }
        }
        Some(started.elapsed().as_millis() as u32 / 5)
    }

    /// One request to the first endpoint with a 4 s timeout.
    async fn quick_check(&self, t: &ScanTarget, r: &Resolved) -> bool {
        let Some(url) = t.endpoints.first() else { return false };
        let Some(host) = host_of(url) else { return false };
        let ips = r.by_host.get(&host).cloned().unwrap_or_default();
        let Some(client) = probe_client(&host, &ips, TlsVer::Chrome) else { return false };
        let res = probe_http_download(&client, url, 16 * 1024, Duration::from_secs(4)).await;
        dl_ok(&res)
    }

    /// Does `ip` serve `host` with a valid certificate? Some(true) yes, Some(false) wrong cert
    /// (stub / block page), None = inconclusive (timeout, reset).
    async fn cert_matches(&self, host: &str, ip: IpAddr) -> Option<bool> {
        let client = probe_client(host, &[ip], TlsVer::V13)?;
        let url = format!("https://{host}/");
        match tokio::time::timeout(Duration::from_secs(6), client.get(&url).send()).await {
            Ok(Ok(_)) => Some(true),
            Ok(Err(e)) => {
                let mut text = e.to_string();
                let mut src = std::error::Error::source(&e);
                while let Some(x) = src {
                    text.push_str(&x.to_string());
                    src = x.source();
                }
                let t = text.to_ascii_lowercase();
                (t.contains("certificate") || t.contains("unknownissuer") || t.contains("notvalidforname"))
                    .then_some(false)
            }
            Err(_) => None,
        }
    }

    /// Does the ISP/router resolver lie about `host`? (NXDOMAIN, empty, bogon, or an address
    /// that does not serve the real site.)
    async fn dns_check(&self, host: &str, doh_ips: &[IpAddr]) -> bool {
        let resolvers = self.isp_resolvers();
        let Some(resolver) = resolvers.first().copied() else { return false };
        match dnsprobe::query_a(resolver, host, Duration::from_secs(2)).await {
            Some(DnsAnswer::NxDomain) | Some(DnsAnswer::Empty) => !doh_ips.is_empty(),
            Some(DnsAnswer::Addresses(addrs)) => {
                if addrs.iter().all(dnsprobe::is_bogon) {
                    return true;
                }
                let doh: BTreeSet<IpAddr> = doh_ips.iter().copied().collect();
                if addrs.iter().any(|a| doh.contains(&IpAddr::V4(*a))) {
                    return false;
                }
                // Different public IPs are normal for CDNs: check the ISP's answer really serves
                // this site (valid certificate); a stub server that accepts TCP fails here.
                match self.cert_matches(host, IpAddr::V4(addrs[0])).await {
                    Some(ok) => !ok,
                    None => {
                        let isp_ok = probe_tcp(SocketAddr::new(IpAddr::V4(addrs[0]), 443), CONNECT_TIMEOUT)
                            .await
                            .is_ok();
                        let real_ok = match doh_ips.first() {
                            Some(ip) => probe_tcp(SocketAddr::new(*ip, 443), CONNECT_TIMEOUT).await.is_ok(),
                            None => false,
                        };
                        !isp_ok && real_ok
                    }
                }
            }
            _ => false,
        }
    }

    /// Scans one service. `None` = cancelled (the old result must be kept, not overwritten).
    #[allow(clippy::too_many_arguments)]
    async fn scan_one(
        self: &Arc<Self>,
        store: &Arc<ServiceStateStore>,
        t: &ScanTarget,
        depth: ScanDepth,
        slot: u16,
        preferred: Option<String>,
        previous: Option<String>,
        control_kbps: Option<u32>,
        country_top: &[String],
    ) -> Option<ScanResult> {
        let cancelled = || store.scan_cancel.load(Ordering::SeqCst);
        let client = plain_client();
        let now = Utc::now;
        let r = self.resolve_target(&client, t).await;
        if r.all.is_empty() {
            return Some(ScanResult {
                state: ServiceState::Failed,
                strategy_id: previous,
                classification: Some(BlockClassification::Unknown),
                dns_blocked: false,
                checked_at: now(),
            });
        }
        let _guard = self.lock_ips(&r.all).await;
        if cancelled() {
            return None;
        }

        // DNS: every endpoint host (poisoning of any of them breaks the service in a browser).
        let mut dns_blocked = false;
        for (host, ips) in &r.by_host {
            if self.dns_check(host, ips).await {
                dns_blocked = true;
                break;
            }
        }

        // TCP first (spec order): a DPI that punishes an IP after a blocked SNI must not turn
        // "DPI" into "IP block".
        let first_host = t.endpoints.first().and_then(|u| host_of(u)).unwrap_or_default();
        let first_ips = r.by_host.get(&first_host).cloned().unwrap_or_default();
        let mut tcp_ok = false;
        for ip in first_ips.iter().take(2) {
            if probe_tcp(SocketAddr::new(*ip, 443), CONNECT_TIMEOUT).await.is_ok() {
                tcp_ok = true;
                break;
            }
        }

        // Without bypass.
        let direct = self.probe_endpoints(t, &r, TlsVer::Chrome).await;
        if cancelled() {
            return None;
        }
        if direct.iter().any(is_geo_block) {
            return Some(ScanResult {
                state: ServiceState::GeoBlock,
                strategy_id: None,
                classification: Some(BlockClassification::GeoBlock),
                dns_blocked,
                checked_at: now(),
            });
        }
        let direct_ok = direct.len() == t.endpoints.len() && direct.iter().all(dl_ok);
        // Throttled only if a neutral control host is clearly faster (not a cable outage).
        let throttled = direct_ok
            && is_throttled(t, &direct)
            && match (t.throttle_kbps, control_kbps) {
                (Some(th), Some(ctrl)) => ctrl >= th.saturating_mul(2),
                (Some(_), None) => true,
                _ => false,
            };
        if direct_ok && !throttled {
            return Some(ScanResult {
                state: if dns_blocked { ServiceState::Ok } else { ServiceState::Direct },
                strategy_id: None,
                classification: Some(if dns_blocked {
                    BlockClassification::Dns
                } else {
                    BlockClassification::Ok
                }),
                dns_blocked,
                checked_at: now(),
            });
        }

        let stalled = direct.iter().any(|d| d.stalled_after_initial_bytes);
        let classification = if !tcp_ok {
            BlockClassification::IpBlock
        } else if throttled {
            BlockClassification::Throttle
        } else if stalled {
            BlockClassification::Freeze
        } else {
            BlockClassification::DpiSni
        };
        if !tcp_ok || t.vpn_route {
            return Some(ScanResult {
                state: ServiceState::NeedVpn,
                strategy_id: None,
                classification: Some(classification),
                dns_blocked,
                checked_at: now(),
            });
        }

        // Strategy search with an isolated winws2 worker limited to the probed IPs.
        let budget = match depth {
            ScanDepth::Fast => FAST_SCAN_BUDGET,
            ScanDepth::Deep => DEEP_SCAN_BUDGET,
        };
        let deadline = Instant::now() + budget;
        let pref = preferred.as_deref().or(previous.as_deref());
        let candidates = rank_candidate_strategies(&self.strategies.strategies, "tls", pref, country_top, false);
        let mut passing: Vec<(String, u8, u32)> = Vec::new();
        let mut incomplete = false;
        let mut start_failures = 0u32;
        for strat in candidates {
            if cancelled() {
                return None;
            }
            if Instant::now() > deadline {
                incomplete = true;
                break;
            }
            if strat.init_preset.as_deref() == Some("randomize_default_tls") && !self.ensure_tls_rnd_preset() {
                continue;
            }
            let args = match compile_scan_worker_args(
                &self.paths.install_dir,
                &self.paths.hostlists_dir(),
                strat,
                &r.all,
                slot,
            ) {
                Ok(a) => a,
                Err(e) => {
                    store
                        .log_redacted("warn", &format!("scan worker args rejected for {}: {e}", strat.id))
                        .await;
                    continue;
                }
            };
            let worker = match self.start_winws2(&args, Some(Duration::from_millis(1500)), true).await {
                Ok(w) => {
                    start_failures = 0;
                    w
                }
                Err(code) => {
                    start_failures += 1;
                    store
                        .log_redacted("warn", &format!("scan worker failed to start: {code}"))
                        .await;
                    if code == "driver_failed" || code == "integrity_failed" || start_failures >= 3 {
                        incomplete = true;
                        break;
                    }
                    continue;
                }
            };
            // Cheap gate first: one Chrome-like request with a short timeout. A filter that
            // silently drops the hello would otherwise cost the full request timeout per variant.
            let result = if self.quick_check(t, &r).await {
                self.verify_through_bypass(t, &r).await
            } else {
                None
            };
            self.kill_worker(worker).await;
            if let Some(lat) = result {
                passing.push((strat.id.clone(), strat.invasiveness, lat));
                if depth == ScanDepth::Fast || passing.len() >= 3 {
                    break;
                }
            }
        }
        if cancelled() {
            return None;
        }
        match pick_best_strategy(&passing, depth) {
            Some(id) => Some(ScanResult {
                state: ServiceState::Ok,
                strategy_id: Some(id),
                classification: Some(classification),
                dns_blocked,
                checked_at: now(),
            }),
            // Ran out of time / workers broke: not proof that only VPN helps — keep the
            // previous strategy and say "doesn't open" instead of demoting to NeedVpn.
            None if incomplete => Some(ScanResult {
                state: ServiceState::Failed,
                strategy_id: previous,
                classification: Some(classification),
                dns_blocked,
                checked_at: now(),
            }),
            None => Some(ScanResult {
                state: ServiceState::NeedVpn,
                strategy_id: None,
                classification: Some(classification),
                dns_blocked,
                checked_at: now(),
            }),
        }
    }

    /// Preflight (Section 5.2): internet at all / whitelist-only regime. Returns the download
    /// speed of a neutral foreign host (to tell throttling from a general slowdown).
    async fn preflight_network(&self) -> Result<Option<u32>, &'static str> {
        let client = plain_client();
        let control = probe_http_download(&client, CONTROL_URLS[0], MIN_VERIFICATION_BYTES, REQUEST_TIMEOUT).await;
        if dl_ok(&control) {
            return Ok(control.throughput_kbps);
        }
        for url in &CONTROL_URLS[1..] {
            if let Ok(r) = client.get(*url).send().await {
                if r.status().as_u16() < 500 {
                    return Ok(None);
                }
            }
        }
        for url in RU_WHITELIST_URLS {
            if let Ok(r) = client.get(*url).send().await {
                if r.status().as_u16() < 500 {
                    return Err("whitelist");
                }
            }
        }
        Err("offline")
    }

    /// Full scan orchestration. Runs in a background task spawned by the RPC handler.
    pub async fn run_scan(
        self: &Arc<Self>,
        store: &Arc<ServiceStateStore>,
        scope: ScanScope,
        depth: ScanDepth,
        service_id: Option<String>,
    ) {
        let started = Instant::now();
        let st = store.status.read().await.clone();
        let targets = self.targets_for(&st, scope, service_id.as_deref());
        let total = targets.len();

        let finish = |store: Arc<ServiceStateStore>| async move {
            {
                let mut s = store.status.write().await;
                s.scanning = false;
            }
            store.broadcast_status().await;
        };

        if total == 0 {
            let _ = store.events.send(ServiceEvent::ScanCompleted {
                working_count: 0,
                total_count: 0,
                vpn_only_ids: vec![],
                duration_seconds: 0,
            });
            finish(Arc::clone(store)).await;
            self.reconcile(store).await;
            return;
        }

        // Stop production bypass (and pause the VPN) while probing (scanning == true in status).
        self.reconcile(store).await;
        if self.refresh_network(store, false).await {
            self.on_network_changed(store).await;
        }
        // Results belong to the network the scan started on, even if it changes meanwhile.
        let profile_id = store.persisted.read().await.current_profile.clone();

        let control_kbps = match self.preflight_network().await {
            Ok(kbps) => {
                let mut s = store.status.write().await;
                s.offline = false;
                s.whitelist_mode = false;
                kbps
            }
            Err(kind) => {
                {
                    let mut s = store.status.write().await;
                    s.offline = kind == "offline";
                    s.whitelist_mode = kind == "whitelist";
                }
                store
                    .log_redacted("warn", &format!("Scan aborted: {kind}"))
                    .await;
                let _ = store.events.send(ServiceEvent::Notification {
                    code: if kind == "offline" { "scan_offline".into() } else { "scan_whitelist".into() },
                    service_id: None,
                });
                finish(Arc::clone(store)).await;
                self.reconcile(store).await;
                return;
            }
        };

        let country = st
            .settings
            .country_override
            .clone()
            .unwrap_or_else(|| st.network.country_code.clone());
        let country_top: Arc<Vec<String>> = Arc::new(if country == "RU" {
            RU_PREFERRED.iter().map(|s| s.to_string()).collect()
        } else {
            Vec::new()
        });
        let previous: BTreeMap<String, String> = {
            let p = store.persisted.read().await;
            p.profiles
                .get(&profile_id)
                .map(|r| {
                    r.results
                        .iter()
                        .chain(r.custom_results.iter())
                        .filter_map(|(k, v)| v.strategy_id.clone().map(|s| (k.clone(), s)))
                        .collect()
                })
                .unwrap_or_default()
        };

        let states: Arc<Mutex<BTreeMap<String, ServiceState>>> = Arc::new(Mutex::new(
            targets.iter().map(|t| (t.id.clone(), ServiceState::Waiting)).collect(),
        ));
        let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let working = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let group_winner: Arc<Mutex<BTreeMap<String, String>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let results: Arc<Mutex<Vec<(ScanTarget, ScanResult)>>> = Arc::new(Mutex::new(Vec::new()));
        let per_service_est: u32 = if depth == ScanDepth::Deep { 40 } else { 15 };

        // Group by infra group: a group runs sequentially so its winner is tried first by
        // the next member (Section 6.3); different groups run in parallel.
        let mut groups: BTreeMap<String, Vec<ScanTarget>> = BTreeMap::new();
        let mut order: Vec<String> = Vec::new();
        for t in targets {
            if !groups.contains_key(&t.infra_group) {
                order.push(t.infra_group.clone());
            }
            groups.entry(t.infra_group.clone()).or_default().push(t);
        }
        let queue: Arc<Mutex<Vec<Vec<ScanTarget>>>> = Arc::new(Mutex::new(
            order.into_iter().rev().filter_map(|g| groups.remove(&g)).collect(),
        ));

        let emit_progress = {
            let store = Arc::clone(store);
            let states = Arc::clone(&states);
            let done = Arc::clone(&done);
            let working = Arc::clone(&working);
            move |current: Option<String>| {
                let store = Arc::clone(&store);
                let states = Arc::clone(&states);
                let done = done.load(Ordering::SeqCst);
                let working = working.load(Ordering::SeqCst);
                async move {
                    let snapshot = states.lock().await.clone();
                    let remaining = (total - done.min(total)) as u32;
                    let _ = store.events.send(ServiceEvent::ScanProgress {
                        percent: ((done * 100) / total.max(1)).min(99) as u8,
                        done,
                        total,
                        eta_seconds: remaining * per_service_est / SCAN_CONCURRENCY.min(total).max(1) as u32,
                        current_service_id: current,
                        found_working_count: working,
                        service_states: snapshot,
                    });
                }
            }
        };
        emit_progress(None).await;

        let mut workers = tokio::task::JoinSet::new();
        for slot in 0..SCAN_CONCURRENCY.min(total) as u16 {
            let engine = Arc::clone(self);
            let store = Arc::clone(store);
            let queue = Arc::clone(&queue);
            let states = Arc::clone(&states);
            let done = Arc::clone(&done);
            let working = Arc::clone(&working);
            let group_winner = Arc::clone(&group_winner);
            let results = Arc::clone(&results);
            let previous = previous.clone();
            let emit = emit_progress.clone();
            let country_top = Arc::clone(&country_top);
            workers.spawn(async move {
                loop {
                    let Some(group) = queue.lock().await.pop() else { break };
                    for t in group {
                        if store.scan_cancel.load(Ordering::SeqCst) || engine.is_shutting_down() {
                            return;
                        }
                        states.lock().await.insert(t.id.clone(), ServiceState::Scanning);
                        emit(Some(t.id.clone())).await;
                        let preferred = group_winner.lock().await.get(&t.infra_group).cloned();
                        let Some(res) = engine
                            .scan_one(
                                &store,
                                &t,
                                depth,
                                slot,
                                preferred,
                                previous.get(&t.id).cloned(),
                                control_kbps,
                                &country_top,
                            )
                            .await
                        else {
                            return; // cancelled: keep the old result
                        };
                        if let Some(sid) = &res.strategy_id {
                            if res.state == ServiceState::Ok {
                                group_winner.lock().await.insert(t.infra_group.clone(), sid.clone());
                            }
                        }
                        if matches!(res.state, ServiceState::Ok | ServiceState::Direct) {
                            working.fetch_add(1, Ordering::SeqCst);
                        }
                        states.lock().await.insert(t.id.clone(), res.state);
                        done.fetch_add(1, Ordering::SeqCst);
                        results.lock().await.push((t.clone(), res));
                        emit(None).await;
                    }
                }
            });
        }
        while workers.join_next().await.is_some() {}

        let cancelled = store.scan_cancel.load(Ordering::SeqCst);
        let results = std::mem::take(&mut *results.lock().await);
        {
            let mut p = store.persisted.write().await;
            let rec: &mut ProfileRecord = p.profiles.entry(profile_id.clone()).or_default();
            for (t, r) in &results {
                if t.is_custom {
                    rec.custom_results.insert(t.id.clone(), r.clone());
                } else {
                    rec.results.insert(t.id.clone(), r.clone());
                }
            }
            if !cancelled && !results.is_empty() {
                rec.last_scan_at = Some(Utc::now());
            }
            p.first_run = false;
        }
        let vpn_only_ids: Vec<String> = results
            .iter()
            .filter(|(_, r)| matches!(r.state, ServiceState::NeedVpn | ServiceState::GeoBlock))
            .map(|(t, _)| t.id.clone())
            .collect();
        let working_count = working.load(Ordering::SeqCst);
        store
            .rebuild_view(|s| {
                s.scanning = false;
                s.first_run = false;
                s.network.is_new_network = false;
            })
            .await;
        store.persist().await;
        if !cancelled {
            let final_states = states.lock().await.clone();
            let _ = store.events.send(ServiceEvent::ScanProgress {
                percent: 100,
                done: total,
                total,
                eta_seconds: 0,
                current_service_id: None,
                found_working_count: working_count,
                service_states: final_states,
            });
            let _ = store.events.send(ServiceEvent::ScanCompleted {
                working_count,
                total_count: total,
                vpn_only_ids,
                duration_seconds: started.elapsed().as_secs().max(1) as u32,
            });
        }
        store.log_redacted(
            "info",
            &format!("Scan finished: {working_count}/{total} working{}", if cancelled { " (cancelled)" } else { "" }),
        )
        .await;
        store.broadcast_status().await;
        // Bring production bypass back with the new strategies, then verify it (Section 5.6).
        self.reconcile(store).await;
        if !cancelled {
            self.verify_production(store, &results).await;
        }
    }

    /// After building the combined config, re-check each bypassed service once through it.
    async fn verify_production(self: &Arc<Self>, store: &Arc<ServiceStateStore>, results: &[(ScanTarget, ScanResult)]) {
        let running = {
            let mut rt = self.rt.lock().await;
            rt.winws2.as_mut().map(|p| p.is_running()).unwrap_or(false)
        };
        if !running {
            return;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let client = plain_client();
        let mut failed = Vec::new();
        for (t, r) in results {
            if r.strategy_id.is_none() {
                continue;
            }
            let res = self.resolve_target(&client, t).await;
            let mut ok = false;
            for _ in 0..2 {
                let probes = self.probe_endpoints(t, &res, TlsVer::Chrome).await;
                if probes.len() == t.endpoints.len() && probes.iter().all(dl_ok) {
                    ok = true;
                    break;
                }
            }
            if !ok {
                failed.push(t.id.clone());
            }
        }
        if failed.is_empty() {
            return;
        }
        store
            .log_redacted(
                "warn",
                &format!("{} service(s) failed with the combined config", failed.len()),
            )
            .await;
        {
            let mut p = store.persisted.write().await;
            let rec = p.profile_mut();
            for id in &failed {
                if let Some(r) = rec.results.get_mut(id) {
                    r.state = ServiceState::Failed;
                }
            }
        }
        store.rebuild_view(|_| {}).await;
        store.persist().await;
        store.broadcast_status().await;
    }

    // ------------------------------------------------------------------ background ticks

    /// Called every few seconds: restarts crashed children with backoff (Section 5.7).
    pub async fn health_tick(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        if !self.live {
            return;
        }
        let mut need_reconcile = false;
        let mut error: Option<(&'static str, String)> = None;
        {
            // A long reconcile holds the lock; just check again on the next tick.
            let Ok(mut rt) = self.rt.try_lock() else { return };
            if self.is_shutting_down() {
                return;
            }
            // Crash counters reset only after a child stayed up for a while (Section 5.7).
            if rt.winws2.is_some() && rt.winws2_started.map(|t| t.elapsed() >= STABLE_AFTER).unwrap_or(false) {
                rt.winws2_backoff.record_stable();
                rt.winws2_started = None;
            }
            if rt.singbox.is_some() && rt.singbox_started.map(|t| t.elapsed() >= STABLE_AFTER).unwrap_or(false) {
                rt.singbox_backoff.record_stable();
                rt.singbox_started = None;
            }
            let pids: Vec<u32> = rt.winws2.iter().chain(rt.singbox.iter()).map(|p| p.pid).collect();
            if let Ok(mut last) = self.last_child_pids.lock() {
                *last = pids;
            }
            if let Some(code) = rt.winws2.as_mut().and_then(|p| p.exit_code()) {
                let tail = rt.winws2.as_ref().map(|p| p.tail().join(" | ")).unwrap_or_default();
                rt.winws2 = None;
                tracing::warn!("winws2 exited with {code}: {tail}");
                match rt.winws2_backoff.record_crash() {
                    Some(delay) => rt.winws2_retry_at = Some(Instant::now() + delay),
                    None => error = Some(("bypass", "winws2_crashed".into())),
                }
            }
            if rt.winws2.is_none() && rt.winws2_retry_at.map(|t| Instant::now() >= t).unwrap_or(false) {
                rt.winws2_retry_at = None;
                rt.winws2_args.clear();
                need_reconcile = true;
            }
            if let Some(code) = rt.singbox.as_mut().and_then(|p| p.exit_code()) {
                rt.singbox = None;
                tracing::warn!("sing-box exited with {code}");
                match rt.singbox_backoff.record_crash() {
                    Some(delay) => rt.singbox_retry_at = Some(Instant::now() + delay),
                    None => error = Some(("vpn", "vpn_crashed".into())),
                }
            }
            if rt.singbox.is_none() && rt.singbox_retry_at.map(|t| Instant::now() >= t).unwrap_or(false) {
                rt.singbox_retry_at = None;
                rt.singbox_config.clear();
                need_reconcile = true;
            }
        }
        if let Some((which, code)) = error {
            {
                let mut s = store.status.write().await;
                if which == "bypass" {
                    s.bypass_error = Some(code);
                } else {
                    s.vpn_error = Some(code);
                }
            }
            store.log_redacted("error", &format!("{which} engine keeps crashing")).await;
            store.broadcast_status().await;
        }
        if need_reconcile {
            let (scanning, bypass_on, vpn_on) = {
                let s = store.status.read().await;
                (s.scanning, s.bypass_on, s.vpn_on)
            };
            if !scanning && (bypass_on || vpn_on) {
                self.reconcile(store).await;
            }
        }
    }

    /// Every 10 minutes while bypass is on: light probe of enabled bypassed services.
    /// Two failures in a row trigger a background re-pick for that service (Section 5.7).
    pub async fn auto_check_tick(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        if !self.live {
            return;
        }
        {
            let mut last = self.last_auto_check.lock().unwrap();
            if last.map(|t| t.elapsed() < Duration::from_secs(600)).unwrap_or(false) {
                return;
            }
            *last = Some(Instant::now());
        }
        let st = store.status.read().await.clone();
        if !st.bypass_on || st.scanning || st.game_pause_active.is_some() || !st.settings.auto_check {
            return;
        }
        let client = plain_client();
        let mut repick: Vec<String> = Vec::new();
        let country = st
            .settings
            .country_override
            .clone()
            .unwrap_or_else(|| st.network.country_code.clone());
        let mut checks: Vec<ScanTarget> = Vec::new();
        for rs in st.services.values() {
            if !rs.enabled
                || rs.route != ServiceRoute::Bypass
                || !matches!(rs.state, ServiceState::Ok | ServiceState::Direct)
            {
                continue;
            }
            let Some(svc) = self.service(&rs.id) else { continue };
            if !svc.regions.contains_key(&country) {
                continue;
            }
            checks.push(ScanTarget {
                id: svc.id.clone(),
                is_custom: false,
                infra_group: svc.infra_group.clone(),
                endpoints: svc.test_endpoints.iter().take(1).cloned().collect(),
                vpn_route: false,
                throttle_kbps: None,
            });
        }
        for cd in &st.custom_domains {
            if cd.enabled && cd.route == ServiceRoute::Bypass && matches!(cd.state, ServiceState::Ok | ServiceState::Direct) {
                checks.push(ScanTarget {
                    id: format!("domain:{}", cd.domain),
                    is_custom: true,
                    infra_group: format!("custom:{}", cd.domain),
                    endpoints: vec![format!("https://{}/", cd.domain)],
                    vpn_route: false,
                    throttle_kbps: None,
                });
            }
        }
        for t in checks {
            if store.status.read().await.scanning {
                return;
            }
            let r = self.resolve_target(&client, &t).await;
            let probes = self.probe_endpoints(&t, &r, TlsVer::Chrome).await;
            let ok = !probes.is_empty() && probes.iter().all(dl_ok);
            let mut tracker = self.auto_check.lock().unwrap();
            if tracker.record_probe(&t.id, ok) {
                tracker.record_probe(&t.id, true); // reset: one re-pick per streak
                repick.push(t.id.clone());
            }
        }
        for id in repick {
            store.log_redacted("info", "Auto-check: re-picking a strategy").await;
            let _ = store.events.send(ServiceEvent::Notification {
                code: "auto_repick".into(),
                service_id: Some(id.clone()),
            });
            if store.begin_scan().await {
                self.run_scan(store, ScanScope::Single, ScanDepth::Fast, Some(id.clone()))
                    .await;
                let state = store
                    .status
                    .read()
                    .await
                    .services
                    .get(&id)
                    .map(|s| s.state);
                let _ = store.events.send(ServiceEvent::Notification {
                    code: if state == Some(ServiceState::Ok) {
                        "service_recovered".into()
                    } else {
                        "service_broken".into()
                    },
                    service_id: Some(id),
                });
            }
        }
    }

    /// Daily signed catalog update from untrusted mirrors (Sections 6.7, 12). The verified file is
    /// cached and takes effect on the next service start (normally the next boot).
    pub async fn update_catalog(&self, store: &Arc<ServiceStateStore>) {
        if !self.live {
            return;
        }
        let Some(key) = catalog_pubkey() else { return };
        let client = plain_client();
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

    /// Makes the next auto-check run immediately (after wake from sleep, Section 5.7).
    pub fn reset_auto_check_timer(&self) {
        if let Ok(mut last) = self.last_auto_check.lock() {
            *last = None;
        }
    }

    /// PIDs of our own children (excluded from conflict detection).
    /// Never waits for the engine lock (a reconcile may run for seconds).
    pub async fn child_pids(&self) -> Vec<u32> {
        let mut out: Vec<u32> = match self.rt.try_lock() {
            Ok(rt) => rt.winws2.iter().chain(rt.singbox.iter()).map(|p| p.pid).collect(),
            Err(_) => self.last_child_pids.lock().map(|v| v.clone()).unwrap_or_default(),
        };
        if let Ok(w) = self.worker_pids.lock() {
            out.extend(w.iter().copied());
        }
        out
    }

    /// New network: DNS snapshot belongs to the old adapter set, so restore it and let
    /// reconcile snapshot + apply again on the current adapters (Section 4.5).
    pub async fn on_network_changed(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        {
            let mut rt = self.rt.lock().await;
            if rt.dns_applied {
                self.restore_dns_snapshot().await;
                rt.dns_applied = false;
            }
        }
        let is_new = store.status.read().await.network.is_new_network;
        if is_new {
            let _ = store.events.send(ServiceEvent::Notification {
                code: "new_network".into(),
                service_id: None,
            });
        }
        self.reconcile(store).await;
    }

    pub async fn snapshot_tail(&self) -> Vec<String> {
        let rt = self.rt.lock().await;
        let mut out = Vec::new();
        if let Some(p) = rt.winws2.as_ref() {
            out.extend(p.tail().into_iter().map(|l| format!("[winws2] {l}")));
        }
        if let Some(p) = rt.singbox.as_ref() {
            out.extend(p.tail().into_iter().map(|l| format!("[sing-box] {l}")));
        }
        out
    }

    /// For diagnostics: a redacted description of the running config.
    pub async fn running_summary(&self) -> String {
        let rt = self.rt.lock().await;
        format!(
            "winws2_running={} profiles={} dns_applied={} vpn_running={} tun_ifidx={:?}",
            rt.winws2.is_some(),
            rt.winws2_args.iter().filter(|a| a.starts_with("--new")).count() + usize::from(!rt.winws2_args.is_empty()),
            rt.dns_applied,
            rt.singbox.is_some(),
            rt.wintun_ifidx
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{derive_services, UserPrefs};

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
    fn tls_fingerprints_build() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        for v in [TlsVer::Chrome, TlsVer::V13, TlsVer::V12] {
            assert!(tls_config(v).is_some(), "{v:?}");
        }
        let chrome = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(chrome.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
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
        let args = engine.build_winws2_args(&vn, None, &[]).unwrap().unwrap();
        eprintln!("VN ARGS:
{}", args.join("
"));
        assert!(args.iter().any(|a| a.starts_with("--hostlist=")));
        assert!(!args.iter().any(|a| a == "--filter-l7=discord"));
        let hl = std::fs::read_to_string(engine.paths.hostlists_dir().join("profile-0.txt")).unwrap();
        assert!(hl.lines().any(|l| l == "steampowered.com"));
        // Russia: Discord + messengers -> Discord voice and STUN profiles.
        let ru = status_for(&engine, "RU");
        let args = engine.build_winws2_args(&ru, Some(42), &["203.0.113.7".parse().unwrap()]).unwrap().unwrap();
        assert!(args.iter().any(|a| a == "--filter-l7=discord"));
        assert!(args.iter().any(|a| a == "--filter-l7=stun"));
        assert!(args.iter().any(|a| a.contains("ifIdx != 42")));
        assert!(args.iter().any(|a| a.starts_with("--ipset-exclude-ip=203.0.113.7")));
        let _ = std::fs::remove_dir_all(&engine.paths.data_dir);
    }

    #[test]
    fn scan_worker_filter_fits_allowlist_with_max_ips() {
        let Some(paths) = dev_paths() else { return };
        let engine = Engine::new(paths, false);
        let ips: Vec<IpAddr> = (1..=MAX_WORKER_IPS as u8)
            .map(|i| IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, i)))
            .collect();
        for strat in engine.strategies.strategies.iter().filter(|s| s.protocol == "tls") {
            let args = compile_scan_worker_args(&engine.paths.install_dir, &engine.paths.hostlists_dir(), strat, &ips, 2);
            assert!(args.is_ok(), "{} rejected: {:?}", strat.id, args.err());
        }
    }
}
