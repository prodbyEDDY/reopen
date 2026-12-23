use crate::domain::validate_custom_domain;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use thiserror::Error;

pub const EMBEDDED_STRATEGIES_JSON: &str = include_str!("../../../catalogs/strategies.json");

/// Local TCP ports from which our own checks connect. The running bypass leaves them alone, so a
/// check sees the network as it is while the bypass keeps working for everything else.
/// Windows hands out ports for other programs from 49152 up.
pub const PROBE_PORTS: PortRange = PortRange { first: 40_000, last: 43_999 };

#[derive(Debug, Error, PartialEq, Eq)]
pub enum StrategyError {
    #[error("failed to parse strategies catalog: {0}")]
    CatalogParse(String),
    #[error("unknown strategy id: {0}")]
    UnknownStrategy(String),
    #[error("allowlist rejected argument `{arg}`: {reason}")]
    AllowlistRejected { arg: String, reason: String },
    #[error("path `{path}` escapes allowed directory")]
    PathEscape { path: String },
    #[error("strategy {0} is not for TCP connections")]
    NotForTcp(String),
}

/// Inclusive range of local TCP ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    /// WinDivert expression for packets of connections made from these ports, both directions.
    fn inside(&self) -> String {
        let side = |field: &str| format!("({field} >= {} and {field} <= {})", self.first, self.last);
        format!("{} or {}", side("tcp.SrcPort"), side("tcp.DstPort"))
    }

    /// Everything else. WinDivert has no "not" for a whole expression, and a comparison with a
    /// TCP port is never true for a UDP packet, so UDP is named separately.
    fn outside(&self) -> String {
        let side = |field: &str| format!("({field} < {} or {field} > {})", self.first, self.last);
        format!("udp or ({} and {})", side("tcp.SrcPort"), side("tcp.DstPort"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategyCatalog {
    pub version: String,
    pub engine: String,
    pub compat_ver: u32,
    pub strategies: Vec<StrategySpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategySpec {
    pub id: String,
    pub protocol: String,
    pub invasiveness: u8,
    pub rank: u32,
    pub requires_tcp_timestamps: bool,
    pub requires_incoming: bool,
    pub requires_empty_tcp: bool,
    pub init_preset: Option<String>,
    pub blobs: Vec<String>,
    pub wf_parts: Vec<String>,
    pub filter_l7: Vec<String>,
    pub default_ports: Vec<u16>,
    pub steps: Vec<StrategyStep>,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategyStep {
    pub payload: Vec<String>,
    pub out_range: Option<String>,
    pub in_range: Option<String>,
    pub actions: Vec<DesyncAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesyncAction {
    pub func: String,
    pub params: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ServiceProfileInput {
    pub profile_name: String,
    pub hostlist_path: PathBuf,
    pub strategy: StrategySpec,
    pub block_quic_fallback: bool,
}

pub fn load_embedded_strategies() -> Result<StrategyCatalog, StrategyError> {
    serde_json::from_str(EMBEDDED_STRATEGIES_JSON)
        .map_err(|e| StrategyError::CatalogParse(e.to_string()))
}

/// One service (or custom domain) that goes through the bypass.
#[derive(Debug, Clone)]
pub struct BypassEntry {
    pub strategy_id: String,
    /// Domains with a weight: how sure we are that this strategy is the right one for them.
    pub domains: Vec<(String, u32)>,
}

fn parents(domain: &str) -> impl Iterator<Item = &str> {
    domain.match_indices('.').map(move |(i, _)| &domain[i + 1..])
}

/// Splits domains into engine profiles as (strategy, domains), in the order the engine must try
/// them. The engine takes the first profile whose list has the host or one of its parents, so
/// every domain goes to exactly one strategy (services share CDNs), and a subdomain comes before
/// its parent when they need different strategies.
pub fn plan_profiles(entries: &[BypassEntry]) -> Vec<(String, Vec<String>)> {
    let mut best: BTreeMap<String, (u32, &str)> = BTreeMap::new();
    for e in entries {
        for (domain, weight) in &e.domains {
            let domain = domain.trim().to_ascii_lowercase();
            if domain.is_empty() {
                continue;
            }
            match best.get(&domain) {
                Some((w, _)) if *w >= *weight => {}
                _ => {
                    best.insert(domain, (*weight, &e.strategy_id));
                }
            }
        }
    }
    // Level = how many times the strategy changes on the way up to the topmost listed parent.
    fn level<'a>(
        domain: &'a str,
        best: &'a BTreeMap<String, (u32, &str)>,
        known: &mut HashMap<&'a str, u32>,
    ) -> u32 {
        if let Some(l) = known.get(domain) {
            return *l;
        }
        let own = best.get(domain).map(|b| b.1);
        let l = parents(domain)
            .find(|p| best.contains_key(*p))
            .map(|p| level(p, best, known) + u32::from(best.get(p).map(|b| b.1) != own))
            .unwrap_or(0);
        known.insert(domain, l);
        l
    }
    let mut known = HashMap::new();
    let mut profiles: BTreeMap<(std::cmp::Reverse<u32>, &str), Vec<String>> = BTreeMap::new();
    for (domain, (_, strategy)) in &best {
        let l = level(domain, &best, &mut known);
        profiles.entry((std::cmp::Reverse(l), *strategy)).or_default().push(domain.clone());
    }
    profiles.into_iter().map(|((_, s), d)| (s.to_string(), d)).collect()
}

/// Writes a validated hostlist file (one punycode/ASCII domain per line, LF endings).
/// The file is left alone when nothing changed: the engine re-reads lists by their time stamp.
pub fn write_hostlist_file(path: &Path, domains: &[String]) -> Result<usize, std::io::Error> {
    let mut clean = BTreeSet::new();
    for d in domains {
        if let Ok(valid) = validate_custom_domain(d) {
            clean.insert(valid);
        }
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("txt.tmp");
    let content = clean.iter().cloned().collect::<Vec<_>>().join("\n") + "\n";
    if std::fs::read(path).map(|old| old == content.as_bytes()).unwrap_or(false) {
        return Ok(clean.len());
    }
    std::fs::write(&tmp, content.as_bytes())?;
    std::fs::rename(&tmp, path)?;
    Ok(clean.len())
}

fn format_desync_action(act: &DesyncAction) -> String {
    let mut s = act.func.clone();
    for (k, v) in &act.params {
        s.push(':');
        s.push_str(k);
        if !v.is_empty() {
            s.push('=');
            s.push_str(v);
        }
    }
    s
}

/// What the running bypass must leave alone.
#[derive(Debug, Clone, Copy, Default)]
pub struct CaptureLimits {
    /// Interface of our own VPN tunnel.
    pub tun_ifidx: Option<u32>,
    /// Local ports of our own checks.
    pub probe_ports: Option<PortRange>,
}

impl CaptureLimits {
    /// VPN server addresses are not part of the filter (a big subscription would exceed the
    /// limit of WinDivert); the profiles skip them with `--ipset-exclude-ip`.
    fn as_filter(&self) -> Option<String> {
        let tun = self.tun_ifidx.map(|idx| format!("ifIdx != {idx}"));
        let probes = self.probe_ports.map(|p| format!("({})", p.outside()));
        let clauses: Vec<String> = tun.into_iter().chain(probes).collect();
        (!clauses.is_empty()).then(|| clauses.join(" and "))
    }
}

/// Compiles multi-profile production `winws2.exe` arguments (`--new` separated)
/// and immediately runs them through `validate_winws2_args` before returning.
pub fn compile_production_args(
    install_dir: &Path,
    hostlists_dir: &Path,
    profiles: &[ServiceProfileInput],
    excluded_vpn_ips: &[IpAddr],
    limits: CaptureLimits,
) -> Result<Vec<String>, StrategyError> {
    let winws2_dir = install_dir.join("winws2");
    let mut tcp_ports = BTreeSet::new();
    let mut udp_ports = BTreeSet::new();
    let mut need_incoming = false;
    let mut need_empty_tcp = false;
    let mut need_tls_rnd = false;
    let mut blobs = BTreeSet::new();
    let mut wf_parts = BTreeSet::new();

    for p in profiles {
        if p.strategy.protocol == "tls" || p.strategy.protocol == "http" {
            for port in &p.strategy.default_ports {
                tcp_ports.insert(*port);
            }
        } else if p.strategy.protocol == "quic" {
            for port in &p.strategy.default_ports {
                udp_ports.insert(*port);
            }
        }
        if p.block_quic_fallback {
            udp_ports.insert(443);
            wf_parts.insert("quic_initial_ietf".to_string());
        }
        need_incoming |= p.strategy.requires_incoming;
        need_empty_tcp |= p.strategy.requires_empty_tcp;
        if p.strategy.init_preset.as_deref() == Some("randomize_default_tls") {
            need_tls_rnd = true;
        }
        for b in &p.strategy.blobs {
            blobs.insert(b.clone());
        }
        for w in &p.strategy.wf_parts {
            wf_parts.insert(w.clone());
        }
    }

    let mut args = vec![
        "--wf-l3=ipv4,ipv6".to_string(),
        "--wf-filter-lan=1".to_string(),
        "--wf-filter-loopback=1".to_string(),
        "--wf-dup-check=1".to_string(),
    ];

    if !tcp_ports.is_empty() {
        let joined = tcp_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        args.push(format!("--wf-tcp-out={joined}"));
        if need_incoming {
            args.push(format!("--wf-tcp-in={joined}"));
        }
    }
    if !udp_ports.is_empty() {
        let joined = udp_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        args.push(format!("--wf-udp-out={joined}"));
    }
    if need_empty_tcp {
        args.push("--wf-tcp-empty=1".to_string());
    }
    for part in &wf_parts {
        let fname = match part.as_str() {
            "quic_initial_ietf" => "windivert_part.quic_initial_ietf.txt",
            "discord_media" => "windivert_part.discord_media.txt",
            "stun" => "windivert_part.stun.txt",
            other => {
                return Err(StrategyError::AllowlistRejected {
                    arg: other.to_string(),
                    reason: "unknown wf_part".into(),
                })
            }
        };
        let path = winws2_dir.join("windivert.filter").join(fname);
        args.push(format!("--wf-raw-part=@{}", path.display()));
    }

    if let Some(filter) = limits.as_filter() {
        args.push(format!("--wf-raw-filter={filter}"));
    }

    // Mandatory Lua init order: zapret-lib.lua -> zapret-antidpi.lua -> optional static preset
    args.push(format!("--lua-init=@{}", winws2_dir.join("lua").join("zapret-lib.lua").display()));
    args.push(format!("--lua-init=@{}", winws2_dir.join("lua").join("zapret-antidpi.lua").display()));
    if need_tls_rnd {
        args.push(format!("--lua-init=@{}", winws2_dir.join("lua").join("reopen-tls-rnd.lua").display()));
    }

    for blob in &blobs {
        if blob == "quic_google" {
            let p = winws2_dir.join("files").join("quic_initial_www_google_com.bin");
            args.push(format!("--blob=quic_google:@{}", p.display()));
        } else {
            return Err(StrategyError::AllowlistRejected {
                arg: blob.clone(),
                reason: "unknown blob id".into(),
            });
        }
    }

    let excluded_vpn_ips = &excluded_vpn_ips[..excluded_vpn_ips.len().min(64)];
    let excl_ip_csv: Option<String> = if excluded_vpn_ips.is_empty() {
        None
    } else {
        Some(
            excluded_vpn_ips
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(","),
        )
    };

    for (idx, prof) in profiles.iter().enumerate() {
        if idx > 0 {
            args.push(format!("--new={}", sanitize_profile_name(&prof.profile_name)));
        }
        emit_profile_args(&mut args, prof, excl_ip_csv.as_deref());

        if prof.block_quic_fallback {
            args.push(format!("--new={}_quic_drop", sanitize_profile_name(&prof.profile_name)));
            args.push("--filter-udp=443".to_string());
            args.push("--filter-l7=quic".to_string());
            args.push(format!("--hostlist={}", prof.hostlist_path.display()));
            args.push("--payload=quic_initial".to_string());
            args.push("--lua-desync=drop".to_string());
        }
    }

    validate_winws2_args(&args, install_dir, hostlists_dir, true)?;
    Ok(args)
}

/// Compiles `winws2.exe` arguments that try one strategy on connections from the local ports
/// `lane` only. Workers on different lanes do not see each other's packets, and the running
/// bypass skips all of them, so many can run at the same time.
pub fn compile_scan_worker_args(
    install_dir: &Path,
    hostlists_dir: &Path,
    strategy: &StrategySpec,
    lane: PortRange,
    tun_ifidx: Option<u32>,
) -> Result<Vec<String>, StrategyError> {
    if strategy.protocol != "tls" && strategy.protocol != "http" {
        return Err(StrategyError::NotForTcp(strategy.id.clone()));
    }
    let mut filter = lane.inside();
    if let Some(idx) = tun_ifidx {
        filter = format!("ifIdx != {idx} and ({filter})");
    }

    let winws2_dir = install_dir.join("winws2");
    // Above the running bypass (0); lanes next to each other get different priorities.
    let priority = 2000 + (lane.first / (lane.last - lane.first + 1).max(1)) % 99;
    let mut args = vec![
        "--wf-l3=ipv4,ipv6".to_string(),
        format!("--wf-priority={priority}"),
        "--wf-filter-lan=1".to_string(),
        "--wf-filter-loopback=1".to_string(),
        "--wf-dup-check=1".to_string(),
    ];
    // The same packets as in the running bypass: what passed the check must work there too.
    if strategy.requires_empty_tcp {
        args.push("--wf-tcp-empty=1".to_string());
    }

    let ports = strategy.default_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
    args.push(format!("--wf-tcp-out={ports}"));
    if strategy.requires_incoming {
        args.push(format!("--wf-tcp-in={ports}"));
    }
    args.push(format!("--wf-raw-filter={filter}"));
    args.push(format!("--lua-init=@{}", winws2_dir.join("lua").join("zapret-lib.lua").display()));
    args.push(format!("--lua-init=@{}", winws2_dir.join("lua").join("zapret-antidpi.lua").display()));
    if strategy.init_preset.as_deref() == Some("randomize_default_tls") {
        args.push(format!("--lua-init=@{}", winws2_dir.join("lua").join("reopen-tls-rnd.lua").display()));
    }
    for blob in &strategy.blobs {
        if blob == "quic_google" {
            args.push(format!(
                "--blob=quic_google:@{}",
                winws2_dir.join("files").join("quic_initial_www_google_com.bin").display()
            ));
        }
    }

    if !strategy.default_ports.is_empty() {
        args.push(format!("--filter-tcp={ports}"));
    }
    if !strategy.filter_l7.is_empty() {
        args.push(format!("--filter-l7={}", strategy.filter_l7.join(",")));
    }
    for step in &strategy.steps {
        if !step.payload.is_empty() {
            args.push(format!("--payload={}", step.payload.join(",")));
        }
        if let Some(orng) = &step.out_range {
            args.push(format!("--out-range={orng}"));
        }
        if let Some(irng) = &step.in_range {
            args.push(format!("--in-range={irng}"));
        }
        for act in &step.actions {
            args.push(format!("--lua-desync={}", format_desync_action(act)));
        }
    }

    validate_winws2_args(&args, install_dir, hostlists_dir, true)?;
    Ok(args)
}

fn sanitize_profile_name(raw: &str) -> String {
    let cleaned: String = raw
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(40)
        .collect();
    if cleaned.is_empty() { "profile".into() } else { cleaned }
}

fn emit_profile_args(args: &mut Vec<String>, prof: &ServiceProfileInput, excl_ip_csv: Option<&str>) {
    if !prof.strategy.default_ports.is_empty() {
        let ports = prof.strategy.default_ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(",");
        if prof.strategy.protocol == "quic" {
            args.push(format!("--filter-udp={ports}"));
        } else {
            args.push(format!("--filter-tcp={ports}"));
        }
    }
    if !prof.strategy.filter_l7.is_empty() {
        args.push(format!("--filter-l7={}", prof.strategy.filter_l7.join(",")));
    }
    if prof.strategy.protocol != "udp-discord" && prof.strategy.protocol != "stun" {
        args.push(format!("--hostlist={}", prof.hostlist_path.display()));
    }
    if let Some(ips) = excl_ip_csv {
        args.push(format!("--ipset-exclude-ip={ips}"));
    }
    for step in &prof.strategy.steps {
        if !step.payload.is_empty() {
            args.push(format!("--payload={}", step.payload.join(",")));
        }
        if let Some(orng) = &step.out_range {
            args.push(format!("--out-range={orng}"));
        }
        if let Some(irng) = &step.in_range {
            args.push(format!("--in-range={irng}"));
        }
        for act in &step.actions {
            args.push(format!("--lua-desync={}", format_desync_action(act)));
        }
    }
}

fn normalize_path_str(p: &Path) -> String {
    p.to_string_lossy().replace('/', "\\").to_ascii_lowercase()
}

fn ensure_confined_path(path_str: &str, allowed_dir: &Path) -> Result<(), StrategyError> {
    if path_str.contains("..") || path_str.contains('\0') {
        return Err(StrategyError::PathEscape {
            path: path_str.to_string(),
        });
    }
    let norm = normalize_path_str(Path::new(path_str));
    let mut prefix = normalize_path_str(allowed_dir);
    if !prefix.ends_with('\\') {
        prefix.push('\\');
    }
    if !norm.starts_with(&prefix) {
        return Err(StrategyError::PathEscape {
            path: path_str.to_string(),
        });
    }
    Ok(())
}

/// Independent second-stage security allowlist validator (Section 3.3 & strategies.md §5).
/// Runs immediately before `reopen-service` spawns `winws2.exe`.
pub fn validate_winws2_args(
    args: &[String],
    install_dir: &Path,
    hostlists_dir: &Path,
    allow_raw_filter: bool,
) -> Result<(), StrategyError> {
    static PORT_RE: OnceLock<Regex> = OnceLock::new();
    static RANGE_RE: OnceLock<Regex> = OnceLock::new();
    static L7_RE: OnceLock<Regex> = OnceLock::new();
    static PAYLOAD_RE: OnceLock<Regex> = OnceLock::new();
    static NEW_RE: OnceLock<Regex> = OnceLock::new();
    static WF_FILTER_RE: OnceLock<Regex> = OnceLock::new();
    static POS_RE: OnceLock<Regex> = OnceLock::new();
    static SEQOVL_RE: OnceLock<Regex> = OnceLock::new();
    static BLOB_VAL_RE: OnceLock<Regex> = OnceLock::new();
    static AUTOTTL_RE: OnceLock<Regex> = OnceLock::new();
    static TTL_RE: OnceLock<Regex> = OnceLock::new();
    static SIGNED_INT_RE: OnceLock<Regex> = OnceLock::new();
    static REPEATS_RE: OnceLock<Regex> = OnceLock::new();
    static TLS_MOD_TOKEN_RE: OnceLock<Regex> = OnceLock::new();

    let port_re = PORT_RE.get_or_init(|| Regex::new(r"^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,15}$").unwrap());
    let range_re = RANGE_RE.get_or_init(|| Regex::new(r"^(([ndbsp][0-9]{1,6})?[-<][ndbsp][0-9]{1,6}|[ax])$").unwrap());
    let l7_re = L7_RE.get_or_init(|| Regex::new(r"^(http|tls|quic|discord|stun)(,(http|tls|quic|discord|stun)){0,4}$").unwrap());
    let payload_re = PAYLOAD_RE.get_or_init(|| Regex::new(r"^(tls_client_hello|http_req|quic_initial|discord_ip_discovery|stun|empty)(,(tls_client_hello|http_req|quic_initial|discord_ip_discovery|stun|empty)){0,5}$").unwrap());
    let new_re = NEW_RE.get_or_init(|| Regex::new(r"^[a-z0-9_-]{1,48}$").unwrap());
    let wf_filter_re = WF_FILTER_RE.get_or_init(|| Regex::new(r"^(?:ifIdx|udp|tcp\.SrcPort|tcp\.DstPort|and|or|!=|[<>]=?|[0-9]{1,10}|[() ])+$").unwrap());
    let pos_re = POS_RE.get_or_init(|| Regex::new(r"^(?:-?[0-9]{1,5}|(?:abs|method|host|endhost|sld|midsld|endsld|extlen|sniext)(?:[+-][0-9]{1,4})?)(?:,(?:-?[0-9]{1,5}|(?:abs|method|host|endhost|sld|midsld|endsld|extlen|sniext)(?:[+-][0-9]{1,4})?)){0,9}$").unwrap());
    let seqovl_re = SEQOVL_RE.get_or_init(|| Regex::new(r"^(?:[0-9]{1,5}|#fake_default_(?:tls|http)|#fake_rnd_tls|(?:method|host|endhost|sld|midsld|endsld|sniext)(?:[+-][0-9]{1,4})?)$").unwrap());
    let blob_val_re = BLOB_VAL_RE.get_or_init(|| Regex::new(r"^(?:fake_default_(?:tls|http|quic)|fake_rnd_tls|quic_google|0x(?:[0-9a-fA-F]{2}){1,64})$").unwrap());
    let autottl_re = AUTOTTL_RE.get_or_init(|| Regex::new(r"^-[1-9],[1-9][0-9]?-[1-9][0-9]?$").unwrap());
    let ttl_re = TTL_RE.get_or_init(|| Regex::new(r"^([1-9]|[1-5][0-9]|6[0-4])$").unwrap());
    let signed_int_re = SIGNED_INT_RE.get_or_init(|| Regex::new(r"^-?[0-9]{1,9}$").unwrap());
    let repeats_re = REPEATS_RE.get_or_init(|| Regex::new(r"^([1-9]|1[0-9]|20)$").unwrap());
    let tls_mod_tok = TLS_MOD_TOKEN_RE.get_or_init(|| Regex::new(r"^(?:rnd|rndsni|dupsid|padencap|none|sni=[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)$").unwrap());

    const ALLOWED_DESYNC_FUNCS: &[&str] = &[
        "multisplit", "multidisorder", "multidisorder_legacy", "fake", "fakedsplit",
        "fakeddisorder", "hostfakesplit", "tcpseg", "oob", "syndata", "wssize",
        "http_hostcase", "http_domcase", "http_methodeol", "http_unixeol",
        "send", "pktmod", "drop",
    ];
    const BARE_FLAGS: &[&str] = &[
        "badsum", "tcp_ts_up", "tcp_nop_del", "nodrop", "optional",
        "nofake1", "nofake2", "nofake3", "nofake4", "ipfrag_disorder",
        "ip6_hopbyhop", "ip6_hopbyhop2", "ip6_destopt", "ip6_routing", "ip6_ah",
    ];
    const ALLOWED_LUA_FILES: &[&str] = &["zapret-lib.lua", "zapret-antidpi.lua", "reopen-tls-rnd.lua"];
    const ALLOWED_WF_PARTS: &[&str] = &[
        "windivert_part.discord_media.txt",
        "windivert_part.quic_initial_ietf.txt",
        "windivert_part.stun.txt",
    ];

    let winws2_lua_dir = install_dir.join("winws2").join("lua");
    let winws2_files_dir = install_dir.join("winws2").join("files");
    let winws2_wf_dir = install_dir.join("winws2").join("windivert.filter");

    for arg in args {
        // Port ranges of the packet filter are written with `<` and `>`.
        let raw_filter = arg.starts_with("--wf-raw-filter=");
        if arg.chars().any(|c| {
            c.is_control()
                || matches!(c, '"' | '\'' | '`' | ';' | '|' | '&' | '$')
                || c == '>' && !raw_filter
        }) {
            return Err(StrategyError::AllowlistRejected {
                arg: arg.clone(),
                reason: "forbidden control or shell metacharacter".into(),
            });
        }
        if arg == "--dry-run" || arg == "--new" {
            continue;
        }
        let Some((flag, val)) = arg.split_once('=') else {
            return Err(StrategyError::AllowlistRejected {
                arg: arg.clone(),
                reason: "argument must use --flag=value form".into(),
            });
        };

        if val.contains('<') && !raw_filter && flag != "--out-range" && flag != "--in-range" {
            return Err(StrategyError::AllowlistRejected {
                arg: arg.clone(),
                reason: "forbidden '<' outside range flag".into(),
            });
        }

        match flag {
            "--wf-l3" | "--filter-l3" => {
                if !matches!(val, "ipv4" | "ipv6" | "ipv4,ipv6") {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "invalid l3".into() });
                }
            }
            "--wf-tcp-out" | "--wf-tcp-in" | "--wf-udp-out" | "--wf-udp-in" | "--filter-tcp" | "--filter-udp" => {
                if !port_re.is_match(val) {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "invalid port spec".into() });
                }
            }
            "--wf-tcp-empty" => {
                if val != "0" && val != "1" {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "expected 0 or 1".into() });
                }
            }
            "--wf-filter-lan" | "--wf-filter-loopback" | "--wf-dup-check" => {
                if val != "1" {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "security flag must be 1".into() });
                }
            }
            "--wf-priority" => {
                let p: i32 = val.parse().map_err(|_| StrategyError::AllowlistRejected { arg: arg.clone(), reason: "bad priority".into() })?;
                if p != 0 && !(2000..=2099).contains(&p) {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "priority out of range".into() });
                }
            }
            "--wf-raw-part" => {
                let Some(path) = val.strip_prefix('@') else {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "wf-raw-part must reference @file".into() });
                };
                ensure_confined_path(path, &winws2_wf_dir)?;
                let fname = Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !ALLOWED_WF_PARTS.contains(&fname) {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "non-allowlisted wf_part file".into() });
                }
            }
            "--wf-raw-filter" => {
                if !allow_raw_filter || val.len() > 1024 || !wf_filter_re.is_match(val) {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "invalid or disallowed wf-raw-filter".into() });
                }
            }
            "--lua-init" => {
                // Strictly forbid inline Lua — ONLY pinned static files under winws2\lua\
                let Some(path) = val.strip_prefix('@') else {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "inline --lua-init is forbidden".into() });
                };
                ensure_confined_path(path, &winws2_lua_dir)?;
                let fname = Path::new(path).file_name().and_then(|s| s.to_str()).unwrap_or("");
                if !ALLOWED_LUA_FILES.contains(&fname) {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "non-allowlisted lua script".into() });
                }
            }
            "--blob" => {
                let Some((bname, bpath)) = val.split_once(":@") else {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "blob must be name:@path".into() });
                };
                if bname != "quic_google" {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "unknown blob name".into() });
                }
                ensure_confined_path(bpath, &winws2_files_dir)?;
            }
            "--new" => {
                if !new_re.is_match(val) {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "invalid profile name".into() });
                }
            }
            "--filter-l7" => {
                if !l7_re.is_match(val) {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "invalid filter-l7".into() });
                }
            }
            "--hostlist" | "--hostlist-exclude" => {
                ensure_confined_path(val, hostlists_dir)?;
                if !val.to_ascii_lowercase().ends_with(".txt") {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "hostlist must end with .txt".into() });
                }
            }
            "--ipset-exclude-ip" => {
                for item in val.split(',') {
                    if item.parse::<IpAddr>().is_err() {
                        return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "invalid exclude IP".into() });
                    }
                }
            }
            "--payload" => {
                if !payload_re.is_match(val) {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "invalid payload".into() });
                }
            }
            "--out-range" | "--in-range" => {
                if !range_re.is_match(val) {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "invalid range".into() });
                }
            }
            "--lua-desync" => {
                if val.len() > 512 {
                    return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "lua-desync too long".into() });
                }
                let mut parts = val.split(':');
                let func = parts.next().unwrap_or("");
                if !ALLOWED_DESYNC_FUNCS.contains(&func) {
                    return Err(StrategyError::AllowlistRejected {
                        arg: arg.clone(),
                        reason: format!("forbidden lua-desync function `{func}`"),
                    });
                }
                let mut param_count = 0usize;
                for token in parts {
                    param_count += 1;
                    if param_count > 16 {
                        return Err(StrategyError::AllowlistRejected { arg: arg.clone(), reason: "too many lua-desync params".into() });
                    }
                    let (k, v_opt) = match token.split_once('=') {
                        Some((k, v)) => (k, Some(v)),
                        None => (token, None),
                    };
                    let ok = match (k, v_opt) {
                        ("pos", Some(v)) => pos_re.is_match(v),
                        ("midhost" | "urp", Some(v)) => pos_re.is_match(v) || v == "b" || v == "e",
                        ("seqovl", Some(v)) => seqovl_re.is_match(v),
                        ("seqovl_pattern" | "pattern" | "blob", Some(v)) => blob_val_re.is_match(v),
                        ("tls_mod", Some(v)) => v.split(',').count() <= 5 && v.split(',').all(|t| tls_mod_tok.is_match(t)),
                        ("ip_ttl" | "ip6_ttl", Some(v)) => ttl_re.is_match(v),
                        ("ip_autottl" | "ip6_autottl", Some(v)) => autottl_re.is_match(v),
                        ("tcp_seq" | "tcp_ack" | "tcp_ts", Some(v)) => signed_int_re.is_match(v),
                        ("tcp_md5", None) => true,
                        ("tcp_md5", Some(v)) => v.len() == 32 && v.chars().all(|c| c.is_ascii_hexdigit()),
                        ("repeats", Some(v)) => repeats_re.is_match(v),
                        ("ip_id", Some(v)) => matches!(v, "seq" | "rnd" | "zero" | "none"),
                        ("ipfrag", None) | ("ipfrag", Some("ipfrag2")) => true,
                        ("disorder_after", None) => true,
                        ("disorder_after", Some(v)) => pos_re.is_match(v),
                        ("ipfrag_pos_udp" | "ipfrag_pos_tcp", Some(v)) => {
                            v.parse::<u16>().map(|n| (8..=1280).contains(&n) && n % 8 == 0).unwrap_or(false)
                        }
                        ("wsize", Some(v)) => v.parse::<u16>().map(|n| n >= 1).unwrap_or(false),
                        ("scale", Some(v)) => v.parse::<u8>().map(|n| n <= 14).unwrap_or(false),
                        ("spell", Some(v)) => v.eq_ignore_ascii_case("host") && v.len() == 4,
                        (bare, None) if BARE_FLAGS.contains(&bare) => true,
                        _ => false,
                    };
                    if !ok {
                        return Err(StrategyError::AllowlistRejected {
                            arg: arg.clone(),
                            reason: format!("forbidden or invalid lua-desync param `{token}`"),
                        });
                    }
                }
            }
            _ => {
                return Err(StrategyError::AllowlistRejected {
                    arg: arg.clone(),
                    reason: format!("flag `{flag}` is not in allowlist"),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn all_45_catalog_strategies_compile_and_pass_allowlist() {
        let cat = load_embedded_strategies().unwrap();
        assert_eq!(cat.strategies.len(), 45);
        let install = Path::new(r"C:\Program Files\Reopen");
        let hostlists = Path::new(r"C:\ProgramData\Reopen\hostlists");

        for strat in &cat.strategies {
            let prof = ServiceProfileInput {
                profile_name: strat.id.clone(),
                hostlist_path: hostlists.join("test.txt"),
                strategy: strat.clone(),
                block_quic_fallback: false,
            };
            let args = compile_production_args(install, hostlists, &[prof], &[], CaptureLimits::default())
                .unwrap_or_else(|e| panic!("strategy {} failed compile/allowlist: {}", strat.id, e));
            assert!(args.iter().any(|a| a.starts_with("--lua-desync=")));
        }
    }

    #[test]
    fn steam_vn_strategy_compiles_with_expected_multisplit_flags() {
        let cat = load_embedded_strategies().unwrap();
        let steam = cat.strategies.iter().find(|s| s.id == "tls-t0-multisplit-1-midsld").unwrap();
        let install = Path::new(r"C:\Program Files\Reopen");
        let hostlists = Path::new(r"C:\ProgramData\Reopen\hostlists");
        let args = compile_production_args(
            install,
            hostlists,
            &[ServiceProfileInput {
                profile_name: "steam".into(),
                hostlist_path: hostlists.join("steam.txt"),
                strategy: steam.clone(),
                block_quic_fallback: false,
            }],
            &[IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))],
            CaptureLimits { tun_ifidx: Some(12), probe_ports: Some(PROBE_PORTS) },
        )
        .unwrap();

        assert!(args.contains(&"--lua-desync=multisplit:pos=1,midsld".to_string()));
        // Neither the VPN tunnel nor our own checks are touched.
        assert!(args.contains(
            &"--wf-raw-filter=ifIdx != 12 and (udp or ((tcp.SrcPort < 40000 or tcp.SrcPort > 43999) \
              and (tcp.DstPort < 40000 or tcp.DstPort > 43999)))"
                .to_string()
        ));
        assert!(args.iter().any(|a| a.starts_with("--ipset-exclude-ip=") && a.contains("198.51.100.10")));
    }

    #[test]
    fn scan_workers_see_only_their_own_ports() {
        let cat = load_embedded_strategies().unwrap();
        let install = Path::new(r"C:\Program Files\Reopen");
        let hostlists = Path::new(r"C:\ProgramData\Reopen\hostlists");
        let lane = PortRange { first: 40_032, last: 40_063 };
        for strat in cat.strategies.iter().filter(|s| s.protocol == "tls") {
            let args = compile_scan_worker_args(install, hostlists, strat, lane, Some(7))
                .unwrap_or_else(|e| panic!("{}: {e}", strat.id));
            assert!(args.contains(
                &"--wf-raw-filter=ifIdx != 7 and ((tcp.SrcPort >= 40032 and tcp.SrcPort <= 40063) \
                  or (tcp.DstPort >= 40032 and tcp.DstPort <= 40063))"
                    .to_string()
            ));
            let priority = args.iter().find_map(|a| a.strip_prefix("--wf-priority=")).unwrap();
            assert!(priority.parse::<u16>().unwrap() >= 2000);
        }
        let udp = cat.strategies.iter().find(|s| s.protocol == "stun").unwrap();
        assert!(compile_scan_worker_args(install, hostlists, udp, lane, None).is_err());
    }

    fn entry(strategy: &str, weight: u32, domains: &[&str]) -> BypassEntry {
        BypassEntry {
            strategy_id: strategy.into(),
            domains: domains.iter().map(|d| (d.to_string(), weight)).collect(),
        }
    }

    /// Strategy the engine would use for `host`: the first list with the host or a parent of it.
    fn strategy_for(plan: &[(String, Vec<String>)], host: &str) -> Option<String> {
        plan.iter()
            .find(|(_, list)| list.iter().any(|d| host == d || host.ends_with(&format!(".{d}"))))
            .map(|(s, _)| s.clone())
    }

    #[test]
    fn a_shared_domain_goes_to_the_surest_strategy_only() {
        let plan = plan_profiles(&[
            entry("a", 1, &["instagram.example", "cdn.example"]),
            entry("b", 5, &["facebook.example", "CDN.example "]),
            entry("c", 5, &["cdn.example"]),
        ]);
        assert_eq!(strategy_for(&plan, "img.cdn.example").as_deref(), Some("b"));
        let lists = plan.iter().filter(|(_, l)| l.iter().any(|d| d == "cdn.example")).count();
        assert_eq!(lists, 1);
        assert_eq!(strategy_for(&plan, "instagram.example").as_deref(), Some("a"));
    }

    #[test]
    fn a_subdomain_is_matched_before_its_parent() {
        // Both strategies have a parent and a subdomain of the other: two lists are not enough.
        let plan = plan_profiles(&[
            entry("a", 1, &["cloud.example", "x.media.example"]),
            entry("b", 1, &["media.example", "shop.cloud.example"]),
            entry("a", 1, &["eu.shop.cloud.example"]),
        ]);
        for (host, want) in [
            ("cloud.example", "a"),
            ("www.cloud.example", "a"),
            ("shop.cloud.example", "b"),
            ("img.shop.cloud.example", "b"),
            ("eu.shop.cloud.example", "a"),
            ("media.example", "b"),
            ("x.media.example", "a"),
        ] {
            assert_eq!(strategy_for(&plan, host).as_deref(), Some(want), "{host}: {plan:?}");
        }
        // Without conflicts there is one list per strategy.
        let plan = plan_profiles(&[
            entry("a", 1, &["one.example", "www.one.example"]),
            entry("a", 1, &["two.example"]),
            entry("b", 1, &["three.example"]),
        ]);
        assert_eq!(plan.len(), 2);
        assert!(plan_profiles(&[]).is_empty());
    }

    #[test]
    fn unchanged_hostlist_is_not_rewritten() {
        let dir = std::env::temp_dir().join(format!("reopen-hostlist-{}", std::process::id()));
        let path = dir.join("profile-0.txt");
        let list = |d: &[&str]| d.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(write_hostlist_file(&path, &list(&["b.example", "a.example"])).unwrap(), 2);
        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        let file = std::fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(old).unwrap();
        drop(file);
        write_hostlist_file(&path, &list(&["a.example", "b.example"])).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().modified().unwrap(), old);
        write_hostlist_file(&path, &list(&["a.example"])).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "a.example\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn allowlist_blocks_arbitrary_lua_and_dangerous_flags() {
        let install = Path::new(r"C:\Program Files\Reopen");
        let hostlists = Path::new(r"C:\ProgramData\Reopen\hostlists");

        let attacks: Vec<Vec<String>> = vec![
            vec!["--lua-init=os.execute('calc.exe')".into()],
            vec![r"--lua-init=@C:\Temp\evil.lua".into()],
            vec![r"--lua-init=@C:\Program Files\Reopen\winws2\lua\zapret-auto.lua".into()],
            vec!["--lua-desync=luaexec:code=os.exit()".into()],
            vec!["--lua-desync=fake:blob=fake_default_tls:fool=os_exec".into()],
            vec!["--lua-desync=fake:blob=fake_default_tls:repeats=999".into()],
            vec![r"--hostlist=C:\ProgramData\Reopen\hostlists\..\..\Windows\win.ini".into()],
            vec![r"--wf-save=C:\pwn.txt".into()],
            vec!["--wf-raw=true".into()],
            vec![r"--writable=C:\Temp".into()],
            vec!["--wf-tcp-out=443;calc".into()],
            vec!["--wf-raw-filter=true".into()],
            vec!["--wf-raw-filter=ip.DstAddr=192.0.2.1".into()],
            vec!["--wf-tcp-out=443>x".into()],
        ];
        for attack in attacks {
            assert!(
                validate_winws2_args(&attack, install, hostlists, true).is_err(),
                "attack MUST be rejected: {:?}",
                attack
            );
        }
    }
}
