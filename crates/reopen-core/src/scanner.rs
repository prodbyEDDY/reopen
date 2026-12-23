use crate::strategy::StrategySpec;
use reopen_ipc::{ConflictProcess, ScanDepth};
use std::collections::BTreeSet;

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::load_embedded_strategies;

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
