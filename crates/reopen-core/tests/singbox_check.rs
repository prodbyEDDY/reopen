//! Validation of the generated sing-box configs.
//!
//! * `real_singbox_check_accepts_every_generated_config` (ignored by default) feeds every
//!   generated config to a REAL `sing-box check -c <file>` (no TUN is opened, nothing is started,
//!   no admin rights needed). Run it with:
//!
//!   ```text
//!   REOPEN_SINGBOX_EXE=C:\path\to\sing-box.exe REOPEN_SINGBOX_RULES_DIR=C:\path\to\rules \
//!     cargo test -p reopen-core --test singbox_check -- --ignored --nocapture
//!   ```
//!
//!   `REOPEN_SINGBOX_RULES_DIR` must contain `geosite-category-ru.srs`, `geosite-tld-ru.srs`
//!   and `geoip-ru.srs` (see `resources/checksums.json`).
//!
//! * The other tests run without the binary and check routing / DNS semantics structurally.
//!
//! All credentials below are fake throwaway values generated only for these fixtures.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use reopen_core::singbox::{generate_ephemeral_probe_config, generate_singbox_config, SingboxGenOptions};
use reopen_core::vpn_parser::{parse_vpn_uri, VpnProtocol, VpnServerConfig};
use reopen_ipc::VpnScope;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const UUID: &str = "61867069-0735-4565-9590-3a8a8e699ca6";
const REALITY_PBK: &str = "Ty7Eu9lx2Fe66UpWYjzhBTcFWyE9JDPWS2TnveCUvCU";
const WG_PRIV: &str = "4M0W1xK3KHTAdq7xS6FUKAfcBgUaL++t3IGRqNq8lW8=";
const WG_PEER_PUB: &str = "nKoM/WfMmKen8UJFVoATAvlkz80S7oon2ws6y0GoXTs=";
const WG_PSK: &str = "ubZupDecQq0aMZL7ropog5lY88bUIdV4p/cmyD0Sz+I=";
const SS2022_KEY: &str = "ubZupDecQq0aMZL7ropog5lY88bUIdV4p/cmyD0Sz+I=";
/// Sample (non-production) ECHConfigList, base64.
const ECH_CONFIG_LIST: &str =
    "AEX+DQBBpQAgACB/RTzhm7HLmMO2mNfnQqq6mCHvNEs5x/kSnmR1hpB3ewAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=";

/// Servers that arrive through subscriptions (Clash YAML / sing-box JSON) rather than URIs.
fn subscription_fixtures() -> Vec<VpnServerConfig> {
    let clash = format!(
        r#"
proxies:
  - {{ name: "C vless ws", type: vless, server: cws.example.com, port: 443, uuid: {UUID}, tls: true, servername: cws.example.com, network: ws, ws-opts: {{ path: "/c?ed=2048", headers: {{ Host: cws.example.com }} }} }}
  - {{ name: "C vless reality grpc", type: vless, server: crg.example.com, port: 443, uuid: {UUID}, tls: true, servername: www.apple.com, client-fingerprint: chrome, network: grpc, grpc-opts: {{ grpc-service-name: grpcsvc }}, reality-opts: {{ public-key: {REALITY_PBK}, short-id: "6ba8" }} }}
  - {{ name: "C vmess h2", type: vmess, server: ch2.example.com, port: 443, uuid: {UUID}, alterId: 0, cipher: auto, tls: true, network: h2, h2-opts: {{ host: [ch2.example.com], path: /h2 }} }}
  - {{ name: "C vmess httpupgrade", type: vmess, server: chu.example.com, port: 80, uuid: {UUID}, alterId: 0, cipher: zero, network: ws, ws-opts: {{ path: /hu, v2ray-http-upgrade: true }} }}
  - {{ name: "C trojan", type: trojan, server: ctr.example.com, port: 443, password: fake, sni: ctr.example.com, skip-cert-verify: true }}
  - {{ name: "C ss v2ray", type: ss, server: css.example.com, port: 443, cipher: aes-128-gcm, password: fake, plugin: v2ray-plugin, plugin-opts: {{ mode: websocket, tls: true, host: css.example.com, path: /ws, mux: false }} }}
  - {{ name: "C hy2", type: hysteria2, server: chy.example.com, port: 443, ports: "20000-21000", password: fake, obfs: salamander, obfs-password: fake, up: "30 Mbps", down: 100 }}
  - {{ name: "C tuic", type: tuic, server: ctu.example.com, port: 443, uuid: {UUID}, password: fake, congestion-controller: bbr, udp-relay-mode: quic, alpn: [h3] }}
  - {{ name: "C wg", type: wireguard, server: 198.51.100.40, port: 51820, ip: 10.8.0.2, ipv6: "fd00:8::2", private-key: "{WG_PRIV}", public-key: "{WG_PEER_PUB}", reserved: [1, 2, 3], mtu: 1280 }}
"#
    );
    let json = format!(
        r#"{{"outbounds":[
          {{"type":"vless","tag":"J vless hu","server":"jhu.example.com","server_port":443,"uuid":"{UUID}","tls":{{"enabled":true,"server_name":"jhu.example.com","utls":{{"enabled":true,"fingerprint":"firefox"}}}},"transport":{{"type":"httpupgrade","host":"jhu.example.com","path":"/up"}}}},
          {{"type":"vmess","tag":"J vmess ws","server":"jws.example.com","server_port":443,"uuid":"{UUID}","security":"auto","tls":{{"enabled":true}},"transport":{{"type":"ws","path":"/ws","headers":{{"Host":"jws.example.com"}},"max_early_data":2048,"early_data_header_name":"Sec-WebSocket-Protocol"}}}},
          {{"type":"hysteria2","tag":"J hy2","server":"jhy.example.com","server_ports":["30000:31000"],"password":"fake","tls":{{"enabled":true,"server_name":"jhy.example.com"}}}}
        ],
        "endpoints":[{{"type":"wireguard","tag":"J wg","address":["10.9.0.2/32"],"private_key":"{WG_PRIV}","peers":[{{"address":"jwg.example.com","port":51820,"public_key":"{WG_PEER_PUB}","allowed_ips":["0.0.0.0/0"],"reserved":[0,0,0]}}]}}]}}"#
    );
    let mut out = reopen_core::vpn_parser::parse_subscription_body(&clash).expect("clash subscription");
    assert_eq!(out.len(), 9, "every Clash fixture must survive parsing");
    let j = reopen_core::vpn_parser::parse_subscription_body(&json).expect("sing-box json subscription");
    assert_eq!(j.len(), 4, "every sing-box JSON fixture must survive parsing");
    out.extend(j);
    out
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// (label, uri) for every supported protocol flavour.
fn fixtures() -> Vec<(&'static str, String)> {
    let vmess_json = format!(
        r#"{{"v":"2","ps":"DE vmess ws","add":"vmess.example.com","port":"443","id":"{UUID}","aid":"0","scy":"auto","net":"ws","type":"none","host":"cdn.example.com","path":"/vm?ed=2048","tls":"tls","sni":"cdn.example.com","alpn":"http/1.1","fp":"chrome"}}"#
    );
    let vmess_plain_json = format!(
        r#"{{"v":"2","ps":"NL vmess tcp","add":"203.0.113.20","port":10086,"id":"{UUID}","aid":0,"scy":"aes-128-gcm","net":"tcp","type":"none","tls":""}}"#
    );
    vec![
        (
            "vless-reality-vision",
            format!(
                "vless://{UUID}@nl.example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk={REALITY_PBK}&sid=d7a4b5ef9eece353&spx=%2F&type=tcp&headerType=none#NL%20Reality"
            ),
        ),
        (
            "vless-ws-tls",
            format!(
                "vless://{UUID}@ws.example.com:443?encryption=none&security=tls&sni=ws.example.com&fp=firefox&alpn=http%2F1.1&type=ws&host=ws.example.com&path=%2Fvless%3Fed%3D2048#DE%20WS"
            ),
        ),
        (
            "vless-grpc-reality",
            format!(
                "vless://{UUID}@203.0.113.11:8443?encryption=none&security=reality&sni=www.apple.com&fp=safari&pbk={REALITY_PBK}&sid=&type=grpc&serviceName=gun-svc&mode=gun#FI%20gRPC"
            ),
        ),
        (
            "vless-httpupgrade-tls",
            format!(
                "vless://{UUID}@hu.example.com:443?encryption=none&security=tls&sni=hu.example.com&type=httpupgrade&host=hu.example.com&path=%2Fup#PL%20HU"
            ),
        ),
        ("vmess-ws-tls", format!("vmess://{}", STANDARD.encode(vmess_json))),
        ("vmess-tcp-plain", format!("vmess://{}", STANDARD.encode(vmess_plain_json))),
        (
            "trojan-tcp-tls",
            "trojan://fake-trojan-pass@trojan.example.com:443?security=tls&sni=trojan.example.com&alpn=h2%2Chttp%2F1.1&fp=chrome#FI%20Trojan".to_string(),
        ),
        (
            "trojan-grpc",
            "trojan://fake-trojan-pass@[2001:db8::10]:8443?security=tls&sni=tg.example.com&type=grpc&serviceName=tgrpc#SG%20Trojan%20gRPC".to_string(),
        ),
        (
            "ss-2022",
            format!("ss://2022-blake3-aes-256-gcm:{}@ss.example.com:8388#SS2022", enc(SS2022_KEY)),
        ),
        (
            "ss-sip002-aead",
            format!("ss://{}@203.0.113.30:8389#SS%20AEAD", URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:fake-ss-pass")),
        ),
        (
            "ss-obfs-plugin",
            format!(
                "ss://{}@ss-obfs.example.com:8390/?plugin={}#SS%20obfs",
                URL_SAFE_NO_PAD.encode("aes-256-gcm:fake-ss-pass"),
                enc("simple-obfs;obfs=http;obfs-host=www.bing.com")
            ),
        ),
        (
            "ss-v2ray-plugin",
            format!(
                "ss://{}@ss-v2.example.com:443/?plugin={}#SS%20v2ray",
                URL_SAFE_NO_PAD.encode("aes-128-gcm:fake-ss-pass"),
                enc("v2ray-plugin;tls;host=ss-v2.example.com;path=/v2")
            ),
        ),
        (
            "ss-legacy-base64",
            format!("ss://{}#Legacy%20SS", STANDARD.encode("aes-256-gcm:fake-ss-pass@198.51.100.7:8391")),
        ),
        (
            "hysteria2-port-hopping-mport",
            "hysteria2://fake-hy2-pass@hy2.example.com:443?mport=20000-30000&obfs=salamander&obfs-password=fake-obfs&sni=hy2.example.com&up=50&down=200#JP%20Hy2".to_string(),
        ),
        (
            "hysteria2-port-hopping-inline",
            "hy2://user:fake-hy2-pass@198.51.100.8:443,5000-6000?sni=hy2b.example.com&insecure=1#JP%20Hy2%20inline".to_string(),
        ),
        (
            "hysteria2-ech",
            format!(
                "hysteria2://fake-hy2-pass@hy2c.example.com:8443?sni=hy2c.example.com&ech={}#NL%20Hy2%20ECH",
                enc(ECH_CONFIG_LIST)
            ),
        ),
        (
            "tuic-v5",
            format!(
                "tuic://{UUID}:fake-tuic-pass@tuic.example.com:443?congestion_control=bbr&alpn=h3&udp_relay_mode=native&reduce_rtt=1&sni=tuic.example.com#US%20TUIC"
            ),
        ),
        (
            "wireguard",
            format!(
                "wireguard://{}@wg.example.com:51820?publickey={}&presharedkey={}&address={}&mtu=1280&reserved=1,2,3#SE%20WG",
                enc(WG_PRIV),
                enc(WG_PEER_PUB),
                enc(WG_PSK),
                enc("10.7.0.2/32,fd00:7::2/128")
            ),
        ),
    ]
}

fn parsed_fixtures() -> Vec<(&'static str, VpnServerConfig)> {
    fixtures()
        .into_iter()
        .map(|(label, uri)| {
            let srv = parse_vpn_uri(&uri).unwrap_or_else(|e| panic!("fixture {label} failed to parse: {e}"));
            (label, srv)
        })
        .collect()
}

fn base_opts(scope: VpnScope, ru_direct: bool, selected: &str, rules_dir: &str, cache: &str) -> SingboxGenOptions {
    SingboxGenOptions {
        scope,
        ru_direct,
        selected_server_id: selected.to_string(),
        vpn_domains: vec!["openai.com".into(), "chatgpt.com".into(), "instagram.com".into(), "x.com".into()],
        direct_domains: vec!["youtube.com".into(), "googlevideo.com".into(), "discord.com".into()],
        rules_dir: rules_dir.to_string(),
        cache_db_path: cache.to_string(),
    }
}

/// Every (name, config) the generator can produce for our fixtures.
fn all_generated_configs(rules_dir: &str, cache: &str) -> Vec<(String, Value)> {
    let servers = parsed_fixtures();
    let all: Vec<VpnServerConfig> = servers.iter().map(|(_, s)| s.clone()).collect();
    let mut out = Vec::new();
    let scopes = [(VpnScope::Blocked, "blocked"), (VpnScope::All, "all")];

    for (label, srv) in &servers {
        for (scope, scope_name) in scopes {
            for ru in [true, false] {
                let opts = base_opts(scope, ru, &srv.id, rules_dir, cache);
                let cfg = generate_singbox_config(std::slice::from_ref(srv), &opts)
                    .unwrap_or_else(|e| panic!("{label}: generation failed: {e}"));
                out.push((format!("single-{label}-{scope_name}-ru{}", ru as u8), cfg));
            }
        }
    }

    for (scope, scope_name) in scopes {
        for ru in [true, false] {
            let opts = base_opts(scope, ru, "auto", rules_dir, cache);
            let cfg = generate_singbox_config(&all, &opts).expect("auto generation");
            out.push((format!("auto-urltest-{scope_name}-ru{}", ru as u8), cfg));

            // Empty domain lists must still produce a valid config.
            let mut empty = base_opts(scope, ru, "auto", rules_dir, cache);
            empty.vpn_domains.clear();
            empty.direct_domains.clear();
            let cfg = generate_singbox_config(&all[..3], &empty).expect("auto generation (empty lists)");
            out.push((format!("auto-urltest-emptylists-{scope_name}-ru{}", ru as u8), cfg));
        }
    }

    // "auto" with a single server degrades to a plain `proxy` outbound.
    let cfg = generate_singbox_config(&all[..1], &base_opts(VpnScope::All, true, "auto", rules_dir, cache)).unwrap();
    out.push(("auto-single-server-all-ru1".into(), cfg));

    // Duplicate servers (same id) must not produce duplicate tags.
    let dup = vec![all[0].clone(), all[0].clone(), all[1].clone()];
    let cfg = generate_singbox_config(&dup, &base_opts(VpnScope::All, false, "auto", rules_dir, cache)).unwrap();
    out.push(("auto-duplicate-ids-all-ru0".into(), cfg));

    // Subscription-derived servers (Clash / sing-box JSON conversions), one config each + urltest.
    let subs = subscription_fixtures();
    for (i, srv) in subs.iter().enumerate() {
        let cfg = generate_singbox_config(std::slice::from_ref(srv), &base_opts(VpnScope::All, true, &srv.id, rules_dir, cache)).unwrap();
        out.push((format!("sub-{i:02}-all-ru1"), cfg));
    }
    let cfg = generate_singbox_config(&subs, &base_opts(VpnScope::Blocked, true, "auto", rules_dir, cache)).unwrap();
    out.push(("sub-auto-urltest-blocked".into(), cfg));

    out.push(("probe-all-servers".into(), generate_ephemeral_probe_config(&all, 19090).unwrap()));
    out.push(("probe-subscriptions".into(), generate_ephemeral_probe_config(&subs, 19092).unwrap()));
    out.push(("probe-single-wireguard".into(), generate_ephemeral_probe_config(&all[all.len() - 1..], 19091).unwrap()));
    out
}

#[test]
#[ignore = "needs a real sing-box binary: set REOPEN_SINGBOX_EXE and REOPEN_SINGBOX_RULES_DIR"]
fn real_singbox_check_accepts_every_generated_config() {
    let exe = PathBuf::from(std::env::var("REOPEN_SINGBOX_EXE").expect("set REOPEN_SINGBOX_EXE to sing-box.exe"));
    let rules_dir = std::env::var("REOPEN_SINGBOX_RULES_DIR").expect("set REOPEN_SINGBOX_RULES_DIR to the .srs folder");
    assert!(exe.is_file(), "sing-box binary not found at {}", exe.display());
    for f in ["geosite-category-ru.srs", "geosite-tld-ru.srs", "geoip-ru.srs"] {
        assert!(Path::new(&rules_dir).join(f).is_file(), "missing rule-set {f} in {rules_dir}");
    }

    let version = Command::new(&exe).arg("version").output().expect("run sing-box version");
    println!("{}", String::from_utf8_lossy(&version.stdout).lines().next().unwrap_or(""));

    let work = std::env::temp_dir().join(format!("reopen-singbox-check-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let cache = work.join("cache.db").to_string_lossy().to_string();

    let mut failures = Vec::new();
    let mut configs = all_generated_configs(&rules_dir, &cache);
    // `check` does not open `initial_path`, so additionally load the shipped .srs files as
    // local rule-sets once to prove this binary can parse them.
    if let Some((_, cfg)) = configs.iter().find(|(n, _)| n == "auto-urltest-all-ru1") {
        let mut local = cfg.clone();
        for rs in local["route"]["rule_set"].as_array_mut().unwrap() {
            if rs["type"] == "remote" {
                *rs = serde_json::json!({
                    "type": "local",
                    "tag": rs["tag"],
                    "format": "binary",
                    "path": rs["initial_path"]
                });
            }
        }
        configs.push(("auto-urltest-all-ru1-local-rule-sets".into(), local));
    }
    for (name, cfg) in &configs {
        let path = work.join(format!("{name}.json"));
        std::fs::write(&path, serde_json::to_vec_pretty(cfg).unwrap()).unwrap();
        let out = Command::new(&exe)
            .current_dir(&work)
            .args(["check", "-c"])
            .arg(&path)
            .output()
            .expect("run sing-box check");
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.success() && !stderr.to_ascii_lowercase().contains("deprecated") && !stderr.contains("WARN") {
            println!("ok    {name}");
        } else {
            println!("FAIL  {name}: {stderr} {stdout}");
            failures.push(format!("{name}: {stderr} {stdout}"));
        }
    }
    println!("{} configs checked, written to {}", configs.len(), work.display());
    assert!(failures.is_empty(), "sing-box check failed for:\n{}", failures.join("\n"));
    if std::env::var_os("REOPEN_SINGBOX_KEEP").is_none() {
        let _ = std::fs::remove_dir_all(&work);
    }
}

// ---------------------------------------------------------------------------------------------
// Semantic checks (no binary needed)
// ---------------------------------------------------------------------------------------------

fn rules(cfg: &Value, section: &str) -> Vec<Value> {
    cfg[section]["rules"].as_array().cloned().unwrap_or_default()
}

fn rule_set_domains(cfg: &Value, tag: &str) -> Vec<String> {
    cfg["route"]["rule_set"]
        .as_array()
        .unwrap()
        .iter()
        .find(|rs| rs["tag"] == tag)
        .map(|rs| {
            rs["rules"][0]["domain_suffix"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Index of the first rule that references the given rule-set tag.
fn rule_index_with_set(rules: &[Value], tag: &str) -> Option<usize> {
    rules.iter().position(|r| {
        r["rule_set"].as_array().map(|a| a.iter().any(|t| t == tag)).unwrap_or(false)
    })
}

fn all_keys(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                out.push(k.clone());
                all_keys(val, out);
            }
        }
        Value::Array(a) => a.iter().for_each(|x| all_keys(x, out)),
        _ => {}
    }
}

fn assert_common_tun_invariants(name: &str, cfg: &Value) {
    // Exactly one inbound: the TUN. Nothing listens on a socket.
    let inbounds = cfg["inbounds"].as_array().unwrap();
    assert_eq!(inbounds.len(), 1, "{name}: only the TUN inbound is allowed");
    assert_eq!(inbounds[0]["type"], "tun", "{name}");
    let mut keys = Vec::new();
    all_keys(cfg, &mut keys);
    for forbidden in ["listen", "listen_port", "clash_api", "v2ray_api", "external_controller"] {
        assert!(!keys.iter().any(|k| k == forbidden), "{name}: must not contain `{forbidden}`");
    }
    // No routing loop: sing-box's own sockets are bound to the physical NIC.
    assert_eq!(cfg["route"]["auto_detect_interface"], true, "{name}");
    assert_eq!(inbounds[0]["auto_route"], true, "{name}");
    assert_eq!(inbounds[0]["strict_route"], true, "{name}");

    let r = rules(cfg, "route");
    // DNS is hijacked before anything else can route it, private ranges go direct before any proxy rule.
    let hijack = r.iter().position(|x| x["action"] == "hijack-dns").expect("hijack-dns rule");
    let private = r
        .iter()
        .position(|x| x["ip_is_private"] == true && x["outbound"] == "direct")
        .expect("ip_is_private -> direct rule");
    let first_proxy = r.iter().position(|x| x["outbound"] == "proxy").unwrap_or(usize::MAX);
    assert!(hijack < private && private < first_proxy, "{name}: rule order");

    // DNS servers: never the ISP/system resolver; the proxied one goes through the tunnel.
    for srv in cfg["dns"]["servers"].as_array().unwrap() {
        let t = srv["type"].as_str().unwrap();
        assert!(!matches!(t, "local" | "dhcp" | "udp" | "tcp"), "{name}: plaintext/ISP DNS server {srv}");
        assert_ne!(srv["detour"], "direct", "{name}: detour to empty direct is invalid");
    }
    let dns_proxy = cfg["dns"]["servers"].as_array().unwrap().iter().find(|s| s["tag"] == "dns-proxy").unwrap();
    assert_eq!(dns_proxy["detour"], "proxy", "{name}");
}

#[test]
fn every_generated_config_keeps_tun_invariants() {
    for (name, cfg) in all_generated_configs(r"C:\rules", r"C:\cache.db") {
        if name.starts_with("probe-") {
            continue;
        }
        assert_common_tun_invariants(&name, &cfg);
    }
}

#[test]
fn scope_blocked_only_vpn_domains_go_to_proxy() {
    let servers: Vec<_> = parsed_fixtures().into_iter().map(|(_, s)| s).collect();
    for ru in [true, false] {
        let opts = base_opts(VpnScope::Blocked, ru, "auto", r"C:\rules", r"C:\cache.db");
        let cfg = generate_singbox_config(&servers, &opts).unwrap();
        assert_eq!(cfg["route"]["final"], "direct");
        assert_eq!(cfg["dns"]["final"], "dns-direct");

        let r = rules(&cfg, "route");
        let proxy_rules: Vec<_> = r.iter().filter(|x| x["outbound"] == "proxy").collect();
        assert_eq!(proxy_rules.len(), 1, "exactly one rule sends traffic to the proxy");
        assert_eq!(proxy_rules[0]["rule_set"], serde_json::json!(["reopen-vpn-domains"]));
        assert_eq!(rule_set_domains(&cfg, "reopen-vpn-domains"), opts.vpn_domains);

        // VPN domains are resolved through the tunnel only, and nothing RU-related can override them.
        let d = rules(&cfg, "dns");
        let vpn_dns = rule_index_with_set(&d, "reopen-vpn-domains").expect("dns rule for vpn domains");
        assert_eq!(d[vpn_dns]["server"], "dns-proxy");
        assert!(rule_index_with_set(&r, "geoip-ru").is_none(), "no RU rule-sets in scope Blocked");
        assert!(rule_index_with_set(&d, "geosite-category-ru").is_none());
    }
}

#[test]
fn scope_all_proxies_everything_except_direct_domains_and_optional_ru() {
    let servers: Vec<_> = parsed_fixtures().into_iter().map(|(_, s)| s).collect();
    for ru in [true, false] {
        let opts = base_opts(VpnScope::All, ru, "auto", r"C:\rules", r"C:\cache.db");
        let cfg = generate_singbox_config(&servers, &opts).unwrap();
        assert_eq!(cfg["route"]["final"], "proxy");
        assert_eq!(cfg["dns"]["final"], "dns-proxy");
        assert_eq!(cfg["outbounds"][0]["type"], "urltest");

        let r = rules(&cfg, "route");
        let d = rules(&cfg, "dns");
        let direct_route = rule_index_with_set(&r, "reopen-direct-domains").unwrap();
        assert_eq!(r[direct_route]["outbound"], "direct");
        assert_eq!(rule_set_domains(&cfg, "reopen-direct-domains"), opts.direct_domains);
        let direct_dns = rule_index_with_set(&d, "reopen-direct-domains").unwrap();
        assert_eq!(d[direct_dns]["server"], "dns-direct");
        // vpn_domains are irrelevant in scope All (everything is proxied anyway).
        assert!(rule_index_with_set(&r, "reopen-vpn-domains").is_none());

        let ru_route = rule_index_with_set(&r, "geoip-ru");
        let ru_dns = rule_index_with_set(&d, "geosite-tld-ru");
        if ru {
            assert_eq!(r[ru_route.unwrap()]["outbound"], "direct");
            assert_eq!(d[ru_dns.unwrap()]["server"], "dns-direct");
            // DNS rules never reference the IP-only rule-set.
            assert!(rule_index_with_set(&d, "geoip-ru").is_none());
            let rs = cfg["route"]["rule_set"].as_array().unwrap();
            for tag in ["geosite-category-ru", "geosite-tld-ru", "geoip-ru"] {
                let set = rs.iter().find(|x| x["tag"] == tag).unwrap();
                assert!(set["initial_path"].as_str().unwrap().starts_with(r"C:\rules"), "{tag}");
            }
        } else {
            assert!(ru_route.is_none() && ru_dns.is_none(), "ru_direct=false must not add RU rules");
        }
        // Every non-final route rule that is not "direct" must be a DNS hijack / sniff.
        for x in &r {
            if let Some(o) = x["outbound"].as_str() {
                assert_eq!(o, "direct", "scope All: only direct exceptions are listed explicitly");
            }
        }
    }
}

#[test]
fn literal_ip_servers_are_excluded_from_tun() {
    let servers: Vec<_> = parsed_fixtures().into_iter().map(|(_, s)| s).collect();
    let cfg = generate_singbox_config(&servers, &base_opts(VpnScope::All, false, "auto", r"C:\r", r"C:\c")).unwrap();
    let excluded: Vec<String> = cfg["inbounds"][0]["route_exclude_address"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    for srv in &servers {
        if let Ok(ip) = srv.host.parse::<std::net::IpAddr>() {
            let cidr = if ip.is_ipv4() { format!("{ip}/32") } else { format!("{ip}/128") };
            assert!(excluded.contains(&cidr), "server {} must bypass the TUN", srv.host);
        }
    }
}

#[test]
fn probe_config_listens_on_loopback_only_and_routes_each_user_to_its_server() {
    let servers: Vec<_> = parsed_fixtures().into_iter().map(|(_, s)| s).collect();
    let cfg = generate_ephemeral_probe_config(&servers, 19090).unwrap();
    let inbounds = cfg["inbounds"].as_array().unwrap();
    assert_eq!(inbounds.len(), 1);
    assert_eq!(inbounds[0]["type"], "socks");
    assert_eq!(inbounds[0]["listen"], "127.0.0.1");
    assert_eq!(inbounds[0]["listen_port"], 19090);
    assert!(cfg.get("experimental").is_none(), "no clash_api / cache in the probe");
    let users = inbounds[0]["users"].as_array().unwrap();
    assert_eq!(users.len(), servers.len());
    for srv in &servers {
        let rule = cfg["route"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["auth_user"] == serde_json::json!([srv.id]))
            .unwrap_or_else(|| panic!("no probe rule for {}", srv.id));
        assert_eq!(rule["outbound"], srv.id);
    }
    // Probe traffic must not be captured by an already running Reopen TUN.
    assert_eq!(cfg["route"]["auto_detect_interface"], true);
}

#[test]
fn fixtures_cover_every_protocol() {
    let kinds: std::collections::BTreeSet<&str> = parsed_fixtures()
        .iter()
        .map(|(_, s)| match s.protocol {
            VpnProtocol::Vless { .. } => "vless",
            VpnProtocol::Vmess { .. } => "vmess",
            VpnProtocol::Trojan { .. } => "trojan",
            VpnProtocol::Shadowsocks { .. } => "ss",
            VpnProtocol::Hysteria2 { .. } => "hy2",
            VpnProtocol::Tuic { .. } => "tuic",
            VpnProtocol::Wireguard { .. } => "wg",
        })
        .collect();
    assert_eq!(kinds.len(), 7);
}
