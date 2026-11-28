use crate::strategy::StrategySpec;
use reopen_ipc::{BlockClassification, ConflictProcess, ScanDepth};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const MIN_VERIFICATION_BYTES: usize = 128 * 1024; // 128 KB (Section 5.3 — catches 16KB TSPU freeze)

/// Known VPN / DPI bypass processes that conflict with scanning or WinDivert (Section 5.2).
const CONFLICT_PROCESSES: &[(&str, &str, &str)] = &[
    ("warp-svc.exe", "Cloudflare WARP", "ACTIVE_VPN_TUNNEL"),
    ("openvpn.exe", "OpenVPN", "ACTIVE_VPN_TUNNEL"),
    ("wireguard.exe", "WireGuard", "ACTIVE_VPN_TUNNEL"),
    ("amneziawg.exe", "AmneziaWG", "ACTIVE_VPN_TUNNEL"),
    ("winws.exe", "zapret (winws)", "ACTIVE_WINDIVERT_BYPASS"),
    ("winws2.exe", "zapret2 (winws2)", "ACTIVE_WINDIVERT_BYPASS"),
    ("goodbyedpi.exe", "GoodbyeDPI", "ACTIVE_WINDIVERT_BYPASS"),
];

pub fn detect_conflict_processes(running_processes: &[String], ignore_own_winws2: bool) -> Vec<ConflictProcess> {
    let mut found = Vec::new();
    let lower: BTreeSet<String> = running_processes.iter().map(|p| p.to_ascii_lowercase()).collect();
    for &(exe, display, reason) in CONFLICT_PROCESSES {
        if ignore_own_winws2 && exe == "winws2.exe" {
            continue;
        }
        if lower.contains(exe) {
            found.push(ConflictProcess {
                display_name: display.to_string(),
                process_name: exe.to_string(),
                reason_code: reason.to_string(),
            });
        }
    }
    found
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeObservation {
    pub internet_ok: bool,
    pub ru_whitelist_reachable: bool,
    pub foreign_control_reachable: bool,
    pub foreign_control_kbps: Option<u32>,
    pub dns_system_ips: Vec<IpAddr>,
    pub dns_doh_ips: Vec<IpAddr>,
    pub dns_nxdomain_or_stub: bool,
    pub tcp_connect_ok: bool,
    pub tls12_real_sni_ok: bool,
    pub tls13_real_sni_ok: bool,
    pub tls13_kyber_real_sni_ok: bool,
    pub tls_neutral_sni_ok: bool,
    pub http_status: Option<u16>,
    pub geo_block_body_hint: bool,
    pub bytes_read: usize,
    pub stalled_after_initial_bytes: bool,
    pub throughput_kbps: Option<u32>,
}

impl Default for ProbeObservation {
    fn default() -> Self {
        Self {
            internet_ok: true,
            ru_whitelist_reachable: true,
            foreign_control_reachable: true,
            foreign_control_kbps: Some(20_000),
            dns_system_ips: vec![],
            dns_doh_ips: vec![],
            dns_nxdomain_or_stub: false,
            tcp_connect_ok: true,
            tls12_real_sni_ok: true,
            tls13_real_sni_ok: true,
            tls13_kyber_real_sni_ok: true,
            tls_neutral_sni_ok: true,
            http_status: Some(200),
            geo_block_body_hint: false,
            bytes_read: 200 * 1024,
            stalled_after_initial_bytes: false,
            throughput_kbps: Some(15_000),
        }
    }
}

/// Evaluates whether a network slowdown is a general ISP/submarine-cable outage
/// rather than targeted throttling (Section 5.3 #8).
pub fn is_global_channel_degraded(control_kbps: Option<u32>, threshold_kbps: u32) -> bool {
    match control_kbps {
        Some(ctrl) => ctrl < threshold_kbps,
        None => false,
    }
}

/// Classifies a single service probe observation into an exact `BlockClassification` (Section 5.3).
pub fn classify_probe(obs: &ProbeObservation, throttle_threshold_kbps: u32) -> BlockClassification {
    if !obs.internet_ok && !obs.ru_whitelist_reachable {
        return BlockClassification::NoNetwork;
    }
    // Mobile whitelist-only mode (Russia 2025-2026): domestic whitelist works, all foreign control hosts blocked
    if obs.ru_whitelist_reachable && !obs.foreign_control_reachable {
        return BlockClassification::WhitelistOnly;
    }
    if obs.dns_nxdomain_or_stub && !obs.dns_doh_ips.is_empty() {
        return BlockClassification::Dns;
    }
    if !obs.dns_doh_ips.is_empty() && !obs.dns_system_ips.is_empty() {
        let doh_set: BTreeSet<IpAddr> = obs.dns_doh_ips.iter().copied().collect();
        let any_overlap = obs.dns_system_ips.iter().any(|ip| doh_set.contains(ip));
        if !any_overlap && !obs.tcp_connect_ok {
            return BlockClassification::Dns;
        }
    }
    if !obs.tcp_connect_ok {
        return BlockClassification::IpBlock;
    }

    let real_tls_ok = obs.tls12_real_sni_ok && obs.tls13_real_sni_ok && obs.tls13_kyber_real_sni_ok;
    if !real_tls_ok {
        if obs.tls_neutral_sni_ok {
            return BlockClassification::DpiSni;
        }
        return BlockClassification::IpBlock;
    }

    if let Some(code) = obs.http_status {
        if code == 451 || (code == 403 && obs.geo_block_body_hint) {
            return BlockClassification::GeoBlock;
        }
    }

    // 16KB TCP freeze detection (TSPU Cloudflare/Hetzner/OVH freeze)
    if obs.stalled_after_initial_bytes || obs.bytes_read < MIN_VERIFICATION_BYTES {
        return BlockClassification::Freeze;
    }

    // Throttling check guarded by neutral foreign control host speed
    if let Some(speed) = obs.throughput_kbps {
        if speed < throttle_threshold_kbps && !is_global_channel_degraded(obs.foreign_control_kbps, throttle_threshold_kbps) {
            return BlockClassification::Throttle;
        }
    }

    BlockClassification::Ok
}

/// Strategy verification gate (Section 5.3 #7 & 5.4):
/// A strategy passes ONLY if classical TLS 1.2, classical TLS 1.3, AND Chrome/Kyber ML-KEM TLS 1.3
/// all succeed with >= 128 KB read across 2 consecutive attempts.
#[derive(Debug, Clone)]
pub struct StrategyAttemptResult {
    pub tls12_ok: bool,
    pub tls13_ok: bool,
    pub tls13_kyber_ok: bool,
    pub bytes_read: usize,
    pub latency_ms: u32,
}

pub fn strategy_attempts_verified(attempts: &[StrategyAttemptResult]) -> bool {
    if attempts.len() < 2 {
        return false;
    }
    attempts.iter().all(|a| {
        a.tls12_ok && a.tls13_ok && a.tls13_kyber_ok && a.bytes_read >= MIN_VERIFICATION_BYTES
    })
}

/// Orders candidate strategies per Section 5.4:
/// (a) previously working in this network profile -> (b) ASN telemetry top -> (c) ascending invasiveness, then rank.
pub fn rank_candidate_strategies<'a>(
    catalog: &'a [StrategySpec],
    protocol: &str,
    previous_winner: Option<&str>,
    asn_top_ids: &[String],
    tcp_timestamps_enabled: bool,
) -> Vec<&'a StrategySpec> {
    let mut matching: Vec<&StrategySpec> = catalog
        .iter()
        .filter(|s| s.protocol == protocol)
        .filter(|s| !s.requires_tcp_timestamps || tcp_timestamps_enabled)
        .collect();

    matching.sort_by_key(|s| {
        let is_prev = previous_winner.map(|p| p == s.id).unwrap_or(false);
        let asn_pos = asn_top_ids.iter().position(|id| id == &s.id);
        let bucket = if is_prev {
            0u8
        } else if asn_pos.is_some() {
            1u8
        } else {
            2u8
        };
        (bucket, asn_pos.unwrap_or(usize::MAX), s.invasiveness, s.rank)
    });
    matching
}

/// Chooses the winning strategy according to scan depth (Section 5.4):
/// Fast scan stops on 1st passing; Deep scan selects lowest invasiveness then lowest average latency.
pub fn pick_best_strategy(
    passing: &[(String, u8, u32)], // (strategy_id, invasiveness, avg_latency_ms)
    depth: ScanDepth,
) -> Option<String> {
    if passing.is_empty() {
        return None;
    }
    match depth {
        ScanDepth::Fast => Some(passing[0].0.clone()),
        ScanDepth::Deep => passing
            .iter()
            .min_by_key(|(_, inv, lat)| (*inv, *lat))
            .map(|(id, _, _)| id.clone()),
    }
}

/// Schedules services into parallel worker batches such that NO two services in the same
/// batch share any resolved IP address (guarantees zero `--wf-raw-filter` collisions, Section 5.5).
pub fn schedule_disjoint_batches(
    service_ips: &BTreeMap<String, Vec<IpAddr>>,
    max_concurrency: usize,
) -> Vec<Vec<String>> {
    let max_c = max_concurrency.max(1);
    let mut remaining: Vec<(String, BTreeSet<IpAddr>)> = service_ips
        .iter()
        .map(|(id, ips)| (id.clone(), ips.iter().copied().collect()))
        .collect();
    let mut batches = Vec::new();

    while !remaining.is_empty() {
        let mut batch = Vec::new();
        let mut used_ips = BTreeSet::new();
        let mut next_remaining = Vec::new();

        for (id, ips) in remaining {
            if batch.len() < max_c && ips.is_disjoint(&used_ips) {
                used_ips.extend(ips.iter().copied());
                batch.push(id);
            } else {
                next_remaining.push((id, ips));
            }
        }
        batches.push(batch);
        remaining = next_remaining;
    }

    batches
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::load_embedded_strategies;
    use std::net::Ipv4Addr;

    #[test]
    fn classifies_dns_dpi_freeze_throttle_geoblock_whitelist_and_cable_outage() {
        // 1. DNS poisoning (VN Steam / RU NSDI)
        let dns_obs = ProbeObservation {
            dns_nxdomain_or_stub: true,
            dns_doh_ips: vec![IpAddr::V4(Ipv4Addr::new(23, 15, 142, 182))],
            ..Default::default()
        };
        assert_eq!(classify_probe(&dns_obs, 2000), BlockClassification::Dns);

        // 2. DPI by SNI (real SNI fails, neutral SNI passes on same IP)
        let sni_obs = ProbeObservation {
            tls13_kyber_real_sni_ok: false,
            tls_neutral_sni_ok: true,
            ..Default::default()
        };
        assert_eq!(classify_probe(&sni_obs, 2000), BlockClassification::DpiSni);

        // 3. IP block (both real and neutral SNI fail)
        let ip_obs = ProbeObservation {
            tls12_real_sni_ok: false,
            tls13_real_sni_ok: false,
            tls13_kyber_real_sni_ok: false,
            tls_neutral_sni_ok: false,
            ..Default::default()
        };
        assert_eq!(classify_probe(&ip_obs, 2000), BlockClassification::IpBlock);

        // 4. 16KB TCP freeze (RU TSPU Cloudflare/Hetzner)
        let freeze_obs = ProbeObservation {
            bytes_read: 16 * 1024,
            stalled_after_initial_bytes: true,
            ..Default::default()
        };
        assert_eq!(classify_probe(&freeze_obs, 2000), BlockClassification::Freeze);

        // 5. Geo-block (403/451 from origin — ChatGPT, Claude)
        let geo_obs = ProbeObservation {
            http_status: Some(403),
            geo_block_body_hint: true,
            ..Default::default()
        };
        assert_eq!(classify_probe(&geo_obs, 2000), BlockClassification::GeoBlock);

        // 6. Targeted throttling vs global submarine cable slowdown
        let throttled = ProbeObservation {
            throughput_kbps: Some(400),
            foreign_control_kbps: Some(25_000),
            ..Default::default()
        };
        assert_eq!(classify_probe(&throttled, 2000), BlockClassification::Throttle);

        let cable_cut = ProbeObservation {
            throughput_kbps: Some(400),
            foreign_control_kbps: Some(500),
            ..Default::default()
        };
        assert_eq!(classify_probe(&cable_cut, 2000), BlockClassification::Ok);

        // 7. Whitelist-only mode (RU mobile restrictions)
        let whitelist = ProbeObservation {
            ru_whitelist_reachable: true,
            foreign_control_reachable: false,
            ..Default::default()
        };
        assert_eq!(classify_probe(&whitelist, 2000), BlockClassification::WhitelistOnly);
    }

    #[test]
    fn requires_kyber_and_classical_twice_with_128kb() {
        let pass = StrategyAttemptResult {
            tls12_ok: true,
            tls13_ok: true,
            tls13_kyber_ok: true,
            bytes_read: 131_072,
            latency_ms: 85,
        };
        assert!(!strategy_attempts_verified(&[pass.clone()])); // needs 2 consecutive
        assert!(strategy_attempts_verified(&[pass.clone(), pass.clone()]));

        let fail_kyber = StrategyAttemptResult {
            tls13_kyber_ok: false,
            ..pass.clone()
        };
        assert!(!strategy_attempts_verified(&[pass, fail_kyber]));
    }

    #[test]
    fn parallel_scheduler_never_runs_shared_cdn_ips_concurrently() {
        let cf_ip = IpAddr::V4(Ipv4Addr::new(104, 16, 1, 1));
        let steam_ip = IpAddr::V4(Ipv4Addr::new(23, 15, 142, 182));
        let mut map = BTreeMap::new();
        map.insert("patreon".into(), vec![cf_ip]);
        map.insert("medium".into(), vec![cf_ip]);
        map.insert("steam".into(), vec![steam_ip]);

        let batches = schedule_disjoint_batches(&map, 4);
        assert_eq!(batches.len(), 2);
        // patreon and medium must be in different batches; steam can share batch with one of them
        assert!(!(batches[0].contains(&"patreon".to_string()) && batches[0].contains(&"medium".to_string())));
    }

    #[test]
    fn ranks_previous_winner_then_asn_top_then_invasiveness() {
        let cat = load_embedded_strategies().unwrap();
        let ranked = rank_candidate_strategies(
            &cat.strategies,
            "tls",
            Some("tls-t3-fake-autottl-multisplit"),
            &["tls-t2-fake-badseq".into()],
            false,
        );
        assert_eq!(ranked[0].id, "tls-t3-fake-autottl-multisplit");
        assert_eq!(ranked[1].id, "tls-t2-fake-badseq");
        assert_eq!(ranked[2].invasiveness, 0);
        // Strategies requiring TCP timestamps are skipped when disabled
        assert!(ranked.iter().all(|s| !s.requires_tcp_timestamps));
    }

    #[test]
    fn detects_conflicting_vpn_and_bypass_processes() {
        let procs = vec!["explorer.exe".into(), "warp-svc.exe".into(), "GoodbyeDPI.exe".into()];
        let conflicts = detect_conflict_processes(&procs, true);
        assert_eq!(conflicts.len(), 2);
    }
}
