use crate::vpn_parser::{
    check_singbox_compat, normalize_server, TlsConfig, TransportConfig, VpnProtocol, VpnServerConfig,
};
use reopen_ipc::VpnScope;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use thiserror::Error;

pub const TUN_INTERFACE_NAME: &str = "ReopenTun";
/// Password of the per-server users of the ephemeral latency-probe SOCKS inbound.
pub const PROBE_SOCKS_PASSWORD: &str = "probe";

#[derive(Debug, Error)]
pub enum SingboxConfigError {
    #[error("no VPN servers configured")]
    NoServers,
    #[error("selected server '{0}' not found")]
    ServerNotFound(String),
}

#[derive(Debug, Clone)]
pub struct SingboxGenOptions {
    pub scope: VpnScope,
    pub ru_direct: bool,
    pub selected_server_id: String, // server id or "auto"
    pub vpn_domains: Vec<String>,
    pub direct_domains: Vec<String>,
    pub rules_dir: String, // e.g. C:\Program Files\Reopen\rules
    pub cache_db_path: String, // e.g. C:\ProgramData\Reopen\sing-box-cache.db
}

impl Default for SingboxGenOptions {
    fn default() -> Self {
        Self {
            scope: VpnScope::Blocked,
            ru_direct: true,
            selected_server_id: "auto".to_string(),
            vpn_domains: Vec::new(),
            direct_domains: Vec::new(),
            rules_dir: r"C:\Program Files\Reopen\rules".to_string(),
            cache_db_path: r"C:\ProgramData\Reopen\sing-box-cache.db".to_string(),
        }
    }
}

/// Guarantees strict mutual domain exclusion between `winws2` bypass hostlists and `sing-box`
/// VPN rules: no domain may ever appear in both sets simultaneously (Section 7.4).
pub fn enforce_mutual_domain_exclusion(
    bypass_domains: &[String],
    vpn_domains: &[String],
) -> (Vec<String>, Vec<String>) {
    let vpn_set: BTreeSet<String> = vpn_domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    let bypass_clean: Vec<String> = bypass_domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty() && !vpn_set.contains(d))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (bypass_clean, vpn_set.into_iter().collect())
}

fn build_tls_json(tls: &TlsConfig) -> Option<Value> {
    if !tls.enabled {
        return None;
    }
    let mut obj = serde_json::Map::new();
    obj.insert("enabled".into(), json!(true));
    if let Some(ref sni) = tls.server_name {
        if !sni.is_empty() {
            obj.insert("server_name".into(), json!(sni));
        }
    }
    if tls.insecure && tls.reality_public_key.is_none() {
        obj.insert("insecure".into(), json!(true));
    }
    if tls.disable_sni {
        obj.insert("disable_sni".into(), json!(true));
    }
    if !tls.alpn.is_empty() {
        obj.insert("alpn".into(), json!(tls.alpn));
    }
    if let Some(ref fp) = tls.utls_fingerprint {
        obj.insert("utls".into(), json!({ "enabled": true, "fingerprint": fp }));
    }
    if let Some(ref pbk) = tls.reality_public_key {
        obj.insert(
            "reality".into(),
            json!({
                "enabled": true,
                "public_key": pbk,
                "short_id": tls.reality_short_id.clone().unwrap_or_default()
            }),
        );
    }
    if let Some(ref ech) = tls.ech_config {
        // sing-box expects PEM lines here (raw base64 fails with "invalid ECH configs pem").
        let body: String = ech
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("-----"))
            .collect();
        if !body.is_empty() {
            obj.insert(
                "ech".into(),
                json!({
                    "enabled": true,
                    "config": ["-----BEGIN ECH CONFIGS-----", body, "-----END ECH CONFIGS-----"]
                }),
            );
        }
    }
    Some(Value::Object(obj))
}

/// Lower-cases, punycodes and de-duplicates a domain list for `domain_suffix`
/// (`*.example.com` / `.example.com` -> `example.com`); garbage entries are dropped.
fn sanitize_domain_list(list: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    list.iter()
        .filter_map(|d| {
            let t = d.trim().trim_start_matches("*.").trim_start_matches('.').trim_end_matches('.');
            if t.is_empty() {
                return None;
            }
            let ascii = idna::domain_to_ascii(t).ok()?.to_ascii_lowercase();
            let ok = !ascii.is_empty()
                && ascii.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
            (ok && seen.insert(ascii.clone())).then_some(ascii)
        })
        .collect()
}

/// Normalizes the servers, drops duplicate ids (sing-box rejects duplicate tags) and, when
/// `skip_incompatible` is set, servers that sing-box would refuse to load. If that would leave
/// nothing, the unfiltered list is kept so sing-box reports the precise error.
fn prepare_servers(servers: &[VpnServerConfig], skip_incompatible: bool) -> Vec<VpnServerConfig> {
    let mut seen = BTreeSet::new();
    let unique: Vec<VpnServerConfig> = servers
        .iter()
        .cloned()
        .map(normalize_server)
        .filter(|s| seen.insert(s.id.clone()))
        .collect();
    if !skip_incompatible {
        return unique;
    }
    let usable: Vec<VpnServerConfig> = unique
        .iter()
        .filter(|s| match check_singbox_compat(s) {
            Ok(()) => true,
            Err(e) => {
                tracing::warn!(server_id = %s.id, error = %e, "skipping VPN server sing-box cannot load");
                false
            }
        })
        .cloned()
        .collect();
    if usable.is_empty() {
        unique
    } else {
        usable
    }
}

/// `/32` or `/128` for servers given as IP literals, so the TUN never captures traffic to the
/// VPN server itself (defence in depth on top of `auto_detect_interface`).
fn server_ip_exclusions(servers: &[VpnServerConfig]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for s in servers {
        if let Ok(ip) = s.host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
            out.insert(match ip {
                std::net::IpAddr::V4(v4) => format!("{v4}/32"),
                std::net::IpAddr::V6(v6) => format!("{v6}/128"),
            });
        }
    }
    out.into_iter().collect()
}

fn build_transport_json(tr: &TransportConfig) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("type".into(), json!(tr.kind));
    match tr.kind.as_str() {
        "ws" => {
            if let Some(ref p) = tr.path {
                obj.insert("path".into(), json!(p));
            }
            if let Some(ref h) = tr.host {
                obj.insert("headers".into(), json!({ "Host": h }));
            }
            if let Some(ed) = tr.max_early_data {
                obj.insert("max_early_data".into(), json!(ed));
                if let Some(ref hdr) = tr.early_data_header_name {
                    obj.insert("early_data_header_name".into(), json!(hdr));
                }
            }
        }
        "grpc" => {
            if let Some(ref sn) = tr.service_name {
                obj.insert("service_name".into(), json!(sn));
            }
        }
        "httpupgrade" => {
            if let Some(ref p) = tr.path {
                obj.insert("path".into(), json!(p));
            }
            if let Some(ref h) = tr.host {
                obj.insert("host".into(), json!(h));
            }
        }
        "http" => {
            if let Some(ref p) = tr.path {
                obj.insert("path".into(), json!(p));
            }
            if let Some(ref h) = tr.host {
                obj.insert("host".into(), json!([h]));
            }
        }
        _ => {}
    }
    Value::Object(obj)
}

enum CompiledNode {
    Outbound(Value),
    Endpoint(Value),
}

fn compile_server_node(tag: &str, srv: &VpnServerConfig) -> CompiledNode {
    match &srv.protocol {
        VpnProtocol::Vless {
            uuid,
            flow,
            packet_encoding,
            tls,
            transport,
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!("vless"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(srv.host));
            obj.insert("server_port".into(), json!(srv.port));
            obj.insert("uuid".into(), json!(uuid));
            if let Some(f) = flow {
                obj.insert("flow".into(), json!(f));
            }
            if let Some(pe) = packet_encoding {
                obj.insert("packet_encoding".into(), json!(pe));
            }
            if let Some(t) = build_tls_json(tls) {
                obj.insert("tls".into(), t);
            }
            if let Some(tr) = transport {
                obj.insert("transport".into(), build_transport_json(tr));
            }
            CompiledNode::Outbound(Value::Object(obj))
        }
        VpnProtocol::Vmess {
            uuid,
            alter_id,
            security,
            tls,
            transport,
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!("vmess"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(srv.host));
            obj.insert("server_port".into(), json!(srv.port));
            obj.insert("uuid".into(), json!(uuid));
            obj.insert("alter_id".into(), json!(alter_id));
            obj.insert("security".into(), json!(security));
            if let Some(t) = build_tls_json(tls) {
                obj.insert("tls".into(), t);
            }
            if let Some(tr) = transport {
                obj.insert("transport".into(), build_transport_json(tr));
            }
            CompiledNode::Outbound(Value::Object(obj))
        }
        VpnProtocol::Trojan {
            password,
            tls,
            transport,
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!("trojan"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(srv.host));
            obj.insert("server_port".into(), json!(srv.port));
            obj.insert("password".into(), json!(password));
            if let Some(t) = build_tls_json(tls) {
                obj.insert("tls".into(), t);
            }
            if let Some(tr) = transport {
                obj.insert("transport".into(), build_transport_json(tr));
            }
            CompiledNode::Outbound(Value::Object(obj))
        }
        VpnProtocol::Shadowsocks {
            method,
            password,
            plugin,
            plugin_opts,
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!("shadowsocks"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(srv.host));
            obj.insert("server_port".into(), json!(srv.port));
            obj.insert("method".into(), json!(method));
            obj.insert("password".into(), json!(password));
            if let Some(p) = plugin {
                obj.insert("plugin".into(), json!(p));
            }
            if let Some(po) = plugin_opts {
                obj.insert("plugin_opts".into(), json!(po));
            }
            CompiledNode::Outbound(Value::Object(obj))
        }
        VpnProtocol::Hysteria2 {
            password,
            server_ports,
            obfs_type,
            obfs_password,
            up_mbps,
            down_mbps,
            tls,
            ..
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!("hysteria2"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(srv.host));
            if server_ports.is_empty() {
                obj.insert("server_port".into(), json!(srv.port));
            } else {
                // sing-box 1.11+: server_ports replaces server_port when port hopping is active
                obj.insert("server_ports".into(), json!(server_ports));
            }
            obj.insert("password".into(), json!(password));
            if let (Some(ot), Some(op)) = (obfs_type, obfs_password) {
                obj.insert("obfs".into(), json!({ "type": ot, "password": op }));
            }
            if let Some(up) = up_mbps {
                obj.insert("up_mbps".into(), json!(up));
            }
            if let Some(dn) = down_mbps {
                obj.insert("down_mbps".into(), json!(dn));
            }
            if let Some(t) = build_tls_json(tls) {
                obj.insert("tls".into(), t);
            }
            CompiledNode::Outbound(Value::Object(obj))
        }
        VpnProtocol::Tuic {
            uuid,
            password,
            congestion_control,
            udp_relay_mode,
            zero_rtt_handshake,
            tls,
        } => {
            let mut obj = serde_json::Map::new();
            obj.insert("type".into(), json!("tuic"));
            obj.insert("tag".into(), json!(tag));
            obj.insert("server".into(), json!(srv.host));
            obj.insert("server_port".into(), json!(srv.port));
            obj.insert("uuid".into(), json!(uuid));
            obj.insert("password".into(), json!(password));
            obj.insert("congestion_control".into(), json!(congestion_control));
            obj.insert("udp_relay_mode".into(), json!(udp_relay_mode));
            if *zero_rtt_handshake {
                obj.insert("zero_rtt_handshake".into(), json!(true));
            }
            if let Some(t) = build_tls_json(tls) {
                obj.insert("tls".into(), t);
            }
            CompiledNode::Outbound(Value::Object(obj))
        }
        VpnProtocol::Wireguard {
            private_key,
            public_key,
            pre_shared_key,
            addresses,
            mtu,
            reserved,
        } => {
            // sing-box v1.13+ / v1.14.6: WireGuard MUST be emitted in top-level `endpoints[]` (NEVER outbounds[])
            let mut peer = serde_json::Map::new();
            peer.insert("address".into(), json!(srv.host));
            peer.insert("port".into(), json!(srv.port));
            peer.insert("public_key".into(), json!(public_key));
            peer.insert("allowed_ips".into(), json!(["0.0.0.0/0", "::/0"]));
            peer.insert("persistent_keepalive_interval".into(), json!(25));
            if let Some(psk) = pre_shared_key {
                peer.insert("pre_shared_key".into(), json!(psk));
            }
            if let Some(res) = reserved {
                peer.insert("reserved".into(), json!(res));
            }
            CompiledNode::Endpoint(json!({
                "type": "wireguard",
                "tag": tag,
                "system": false,
                "mtu": mtu,
                "address": addresses,
                "private_key": private_key,
                "peers": [Value::Object(peer)]
            }))
        }
    }
}

/// Generates a **`sing-box v1.14.6`** TUN configuration JSON (Section 7.1, 7.4, 7.5), validated
/// against the real binary with `sing-box check` (see `tests/singbox_check.rs`).
///
/// Semantics:
/// - `VpnScope::Blocked`: only `vpn_domains` go through `proxy` (and are resolved through the
///   tunnel); everything else goes `direct`. `direct_domains` override `vpn_domains`.
/// - `VpnScope::All`: everything goes through `proxy` (DNS too) except `direct_domains` and, when
///   `ru_direct` is set, Russian domains/IPs (`geosite-category-ru`, `geosite-tld-ru`, `geoip-ru`).
/// - Private/LAN ranges always go direct; DNS is hijacked by the TUN and only ever sent over DoH
///   (direct or tunnelled), never to the ISP resolver.
/// - No listening sockets (no mixed/socks inbound, no `clash_api`); sing-box's own sockets are
///   bound to the physical NIC (`auto_detect_interface`) and literal server IPs are excluded from
///   the TUN routes, so there is no routing loop.
/// - No deprecated fields (`geoip`, `geosite`, `inet4_address`, `inbound.sniff`,
///   `independent_cache`, `store_rdrc`, `download_detour`, legacy DNS `address`).
pub fn generate_singbox_config(
    servers: &[VpnServerConfig],
    opts: &SingboxGenOptions,
) -> Result<Value, SingboxConfigError> {
    if servers.is_empty() {
        return Err(SingboxConfigError::NoServers);
    }

    let mut outbounds: Vec<Value> = Vec::new();
    let mut endpoints: Vec<Value> = Vec::new();
    let auto = opts.selected_server_id == "auto";
    let pool = prepare_servers(servers, auto);
    let used_servers: Vec<VpnServerConfig>;

    if auto && pool.len() > 1 {
        let mut member_tags = Vec::new();
        for srv in &pool {
            member_tags.push(srv.id.clone());
            match compile_server_node(&srv.id, srv) {
                CompiledNode::Outbound(v) => outbounds.push(v),
                CompiledNode::Endpoint(v) => endpoints.push(v),
            }
        }
        outbounds.insert(
            0,
            json!({
                "type": "urltest",
                "tag": "proxy",
                "outbounds": member_tags,
                "url": "https://www.gstatic.com/generate_204",
                "interval": "3m",
                "tolerance": 50,
                "idle_timeout": "30m",
                "interrupt_exist_connections": false
            }),
        );
        used_servers = pool;
    } else {
        let chosen = if auto {
            pool.first().ok_or(SingboxConfigError::NoServers)?.clone()
        } else {
            pool.iter()
                .find(|s| s.id == opts.selected_server_id)
                .cloned()
                .ok_or_else(|| SingboxConfigError::ServerNotFound(opts.selected_server_id.clone()))?
        };
        if let Err(e) = check_singbox_compat(&chosen) {
            tracing::warn!(server_id = %chosen.id, error = %e, "selected VPN server will likely be rejected by sing-box");
        }
        match compile_server_node("proxy", &chosen) {
            CompiledNode::Outbound(v) => outbounds.push(v),
            CompiledNode::Endpoint(v) => endpoints.push(v),
        }
        used_servers = vec![chosen];
    }

    outbounds.push(json!({
        "type": "direct",
        "tag": "direct"
    }));

    let vpn_domains = sanitize_domain_list(&opts.vpn_domains);
    let direct_domains = sanitize_domain_list(&opts.direct_domains);

    // In scope Blocked everything that is not explicitly listed already goes direct, so RU
    // rule-sets would only be able to steal user-chosen VPN domains: they are scope-All only.
    let include_ru_rules = opts.scope == VpnScope::All && opts.ru_direct;
    let mut rule_sets: Vec<Value> = Vec::new();
    let mut dns_rules: Vec<Value> = Vec::new();
    let mut route_rules: Vec<Value> = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "action": "route", "outbound": "direct" }),
    ];

    if !direct_domains.is_empty() {
        rule_sets.push(json!({
            "type": "inline",
            "tag": "reopen-direct-domains",
            "rules": [{ "domain_suffix": direct_domains }]
        }));
        dns_rules.push(json!({
            "rule_set": ["reopen-direct-domains"],
            "action": "route",
            "server": "dns-direct"
        }));
        route_rules.push(json!({
            "rule_set": ["reopen-direct-domains"],
            "action": "route",
            "outbound": "direct"
        }));
    }

    if include_ru_rules {
        let remote = |tag: &str, url: &str| {
            json!({
                "type": "remote",
                "tag": tag,
                "format": "binary",
                "url": url,
                // shipped offline copy, used until the first successful (tunnelled) download
                "initial_path": format!(r"{}\{}.srs", opts.rules_dir.trim_end_matches(['\\', '/']), tag),
                "http_client": "http-proxy",
                "update_interval": "7d"
            })
        };
        rule_sets.push(remote(
            "geosite-category-ru",
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ru.srs",
        ));
        rule_sets.push(remote(
            "geosite-tld-ru",
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-tld-ru.srs",
        ));
        rule_sets.push(remote(
            "geoip-ru",
            "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ru.srs",
        ));

        // DNS rules reference ONLY domain rule-sets (never IP-only geoip-ru without match_response)
        dns_rules.push(json!({
            "rule_set": ["geosite-category-ru", "geosite-tld-ru"],
            "action": "route",
            "server": "dns-direct"
        }));
        route_rules.push(json!({
            "rule_set": ["geosite-category-ru", "geosite-tld-ru", "geoip-ru"],
            "action": "route",
            "outbound": "direct"
        }));
    }

    let (dns_final, route_final) = match opts.scope {
        VpnScope::Blocked => {
            if !vpn_domains.is_empty() {
                rule_sets.push(json!({
                    "type": "inline",
                    "tag": "reopen-vpn-domains",
                    "rules": [{ "domain_suffix": vpn_domains }]
                }));
                dns_rules.push(json!({
                    "rule_set": ["reopen-vpn-domains"],
                    "action": "route",
                    "server": "dns-proxy"
                }));
                route_rules.push(json!({
                    "rule_set": ["reopen-vpn-domains"],
                    "action": "route",
                    "outbound": "proxy"
                }));
            }
            ("dns-direct", "direct")
        }
        VpnScope::All => ("dns-proxy", "proxy"),
    };

    let mut route_exclude_address: Vec<String> = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    route_exclude_address.extend(server_ip_exclusions(&used_servers));

    let mut root = serde_json::Map::new();
    root.insert("log".into(), json!({ "level": "warn", "timestamp": true }));
    // Used only to refresh remote rule-sets, always through the tunnel.
    root.insert(
        "http_clients".into(),
        json!([
            { "tag": "http-proxy", "detour": "proxy" }
        ]),
    );
    // `dns-direct` has no `detour`: in the typed (1.12+) DNS server format that means a direct
    // dial through the default (physical, auto-detected) interface.
    root.insert(
        "dns".into(),
        json!({
            "servers": [
                {
                    "tag": "dns-direct",
                    "type": "https",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query"
                },
                {
                    "tag": "dns-proxy",
                    "type": "https",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                    "detour": "proxy"
                }
            ],
            "rules": dns_rules,
            "final": dns_final,
            "strategy": "prefer_ipv4",
            "timeout": "5s",
            // lets domain rules match connections whose domain cannot be sniffed (no SNI/Host)
            "reverse_mapping": true
        }),
    );
    root.insert(
        "inbounds".into(),
        json!([
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": TUN_INTERFACE_NAME,
                "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
                "mtu": 1400,
                "auto_route": true,
                // Windows: blocks port-53 traffic on non-TUN interfaces (no ISP DNS leak)
                "strict_route": true,
                "dns_mode": "hijack",
                // valid in 1.14.x (official build has with_gvisor); `stack` is deprecated in 1.15
                // and must be removed when upgrading.
                "stack": "mixed",
                "route_exclude_address": route_exclude_address
            }
        ]),
    );
    if !endpoints.is_empty() {
        root.insert("endpoints".into(), Value::Array(endpoints));
    }
    root.insert("outbounds".into(), Value::Array(outbounds));
    root.insert(
        "route".into(),
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-direct",
            "default_http_client": "http-proxy",
            "rule_set": rule_sets,
            "rules": route_rules,
            "final": route_final
        }),
    );
    root.insert(
        "experimental".into(),
        json!({
            "cache_file": {
                "enabled": true,
                "path": opts.cache_db_path,
                "store_dns": true
            }
        }),
    );

    Ok(Value::Object(root))
}

/// Generates a short-lived, zero-TUN ephemeral probe config for URL latency testing each server
/// through `127.0.0.1:<port>` via SOCKS5 `auth_user` routing (username = server id, password
/// `probe`; no `clash_api`, no permanent port). Sockets are bound to the physical interface so a
/// running Reopen TUN does not wrap the probe traffic into the active tunnel.
pub fn generate_ephemeral_probe_config(
    servers: &[VpnServerConfig],
    listen_port: u16,
) -> Result<Value, SingboxConfigError> {
    if servers.is_empty() {
        return Err(SingboxConfigError::NoServers);
    }
    let mut users = Vec::new();
    let mut outbounds = Vec::new();
    let mut endpoints = Vec::new();
    let mut rules = Vec::new();

    for srv in prepare_servers(servers, true) {
        users.push(json!({ "username": srv.id, "password": PROBE_SOCKS_PASSWORD }));
        rules.push(json!({
            "auth_user": [srv.id],
            "action": "route",
            "outbound": srv.id
        }));
        match compile_server_node(&srv.id, &srv) {
            CompiledNode::Outbound(v) => outbounds.push(v),
            CompiledNode::Endpoint(v) => endpoints.push(v),
        }
    }
    outbounds.push(json!({ "type": "direct", "tag": "direct" }));

    let mut root = serde_json::Map::new();
    root.insert("log".into(), json!({ "level": "error" }));
    root.insert(
        "dns".into(),
        json!({
            "servers": [
                {
                    "tag": "dns-direct",
                    "type": "https",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query"
                }
            ],
            "final": "dns-direct"
        }),
    );
    root.insert(
        "inbounds".into(),
        json!([
            {
                "type": "socks",
                "tag": "probe-socks",
                "listen": "127.0.0.1",
                "listen_port": listen_port,
                "users": users
            }
        ]),
    );
    if !endpoints.is_empty() {
        root.insert("endpoints".into(), Value::Array(endpoints));
    }
    root.insert("outbounds".into(), Value::Array(outbounds));
    root.insert(
        "route".into(),
        json!({
            "auto_detect_interface": true,
            "default_domain_resolver": "dns-direct",
            "rules": rules,
            "final": "direct"
        }),
    );
    Ok(Value::Object(root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vpn_parser::parse_vpn_uri;

    fn assert_no_deprecated_keys(val: &Value) {
        let serialized = serde_json::to_string(val).unwrap();
        let forbidden = [
            "\"inet4_address\"",
            "\"inet6_address\"",
            "\"geoip\"",
            "\"geosite\"",
            "\"independent_cache\"",
            "\"store_rdrc\"",
            "\"download_detour\"",
            "\"clash_api\"",
            "\"detour\":\"direct\"",
            "\"type\":\"mixed\"",
        ];
        for bad in forbidden {
            assert!(
                !serialized.contains(bad),
                "generated sing-box v1.14.6 config must not contain deprecated/forbidden fragment: {bad}"
            );
        }
    }

    #[test]
    fn mode_a_blocked_routes_only_vpn_domains_through_proxy() {
        let s1 = parse_vpn_uri("vless://11111111-2222-3333-4444-555555555555@nl.example.com:443?security=reality&pbk=Ty7Eu9lx2Fe66UpWYjzhBTcFWyE9JDPWS2TnveCUvCU&sid=01&flow=xtls-rprx-vision#NL").unwrap();
        let s2 = parse_vpn_uri("hysteria2://pass@de.example.com:443?sni=de.example.com#DE").unwrap();
        let opts = SingboxGenOptions {
            scope: VpnScope::Blocked,
            ru_direct: true,
            selected_server_id: "auto".into(),
            vpn_domains: vec!["openai.com".into(), "instagram.com".into()],
            ..Default::default()
        };
        let cfg = generate_singbox_config(&[s1, s2], &opts).unwrap();
        assert_no_deprecated_keys(&cfg);
        assert_eq!(cfg["route"]["final"], "direct");
        assert_eq!(cfg["dns"]["final"], "dns-direct");
        assert_eq!(cfg["outbounds"][0]["type"], "urltest");
        assert_eq!(cfg["inbounds"][0]["dns_mode"], "hijack");
        assert_eq!(cfg["inbounds"][0]["strict_route"], true);
        // RU rule-sets are pointless in scope Blocked (final is direct) and must never steal VPN domains.
        assert!(cfg["route"]["rule_set"].as_array().unwrap().iter().all(|rs| rs["type"] != "remote"));
        let rules = cfg["route"]["rules"].as_array().unwrap();
        let proxied: Vec<_> = rules.iter().filter(|r| r["outbound"] == "proxy").collect();
        assert_eq!(proxied.len(), 1);
        assert_eq!(proxied[0]["rule_set"][0], "reopen-vpn-domains");
    }

    #[test]
    fn mode_b_all_respects_ru_direct_toggle_and_places_wireguard_in_endpoints() {
        let wg = parse_vpn_uri(
            "wireguard://4M0W1xK3KHTAdq7xS6FUKAfcBgUaL%2B%2Bt3IGRqNq8lW8%3D@wg.example.com:51820?publickey=nKoM%2FWfMmKen8UJFVoATAvlkz80S7oon2ws6y0GoXTs%3D&address=10.0.0.2/32#SE",
        )
        .unwrap();

        let cfg_ru_direct = generate_singbox_config(
            &[wg.clone()],
            &SingboxGenOptions {
                scope: VpnScope::All,
                ru_direct: true,
                selected_server_id: wg.id.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_no_deprecated_keys(&cfg_ru_direct);
        assert_eq!(cfg_ru_direct["route"]["final"], "proxy");
        assert_eq!(cfg_ru_direct["dns"]["final"], "dns-proxy");
        assert_eq!(cfg_ru_direct["endpoints"][0]["type"], "wireguard");
        assert_eq!(cfg_ru_direct["endpoints"][0]["system"], false);
        assert!(cfg_ru_direct["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o["type"] != "wireguard"));

        let cfg_all_proxy = generate_singbox_config(
            &[wg.clone()],
            &SingboxGenOptions {
                scope: VpnScope::All,
                ru_direct: false,
                selected_server_id: wg.id.clone(),
                ..Default::default()
            },
        )
        .unwrap();
        assert_no_deprecated_keys(&cfg_all_proxy);
        assert!(cfg_all_proxy["dns"]["rules"].as_array().unwrap().is_empty());
    }

    #[test]
    fn enforces_strict_mutual_domain_exclusion() {
        let (bypass, vpn) = enforce_mutual_domain_exclusion(
            &["youtube.com".into(), "instagram.com".into(), "steamstatic.com".into()],
            &["INSTAGRAM.COM".into(), "openai.com".into()],
        );
        assert!(!bypass.contains(&"instagram.com".to_string()));
        assert!(bypass.contains(&"youtube.com".to_string()));
        assert!(vpn.contains(&"instagram.com".to_string()));
    }

    #[test]
    fn generates_zero_tun_ephemeral_probe_config() {
        let s1 = parse_vpn_uri("trojan://pw@nl.example.com:443#NL").unwrap();
        let cfg = generate_ephemeral_probe_config(&[s1], 19090).unwrap();
        assert_no_deprecated_keys(&cfg);
        assert_eq!(cfg["inbounds"][0]["type"], "socks");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 19090);
    }
}
