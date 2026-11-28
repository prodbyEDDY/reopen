use crate::redact::redact_secrets;
use chrono::Utc;
use reopen_ipc::SystemStatus;
use serde_json::json;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use thiserror::Error;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[derive(Debug, Error)]
pub enum DiagnosticsError {
    #[error("IO error writing diagnostics zip: {0}")]
    Io(#[from] std::io::Error),
    #[error("ZIP compression error: {0}")]
    Zip(#[from] zip::result::ZipError),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Exports a redacted diagnostics archive (`reopen-diagnostics.zip`) per Section 11 & Section 15.
/// Guarantees ZERO VPN secrets (URIs, UUIDs, passwords, keys, hostnames) and ZERO user custom domains
/// ever appear inside any entry of the zip archive.
pub fn export_diagnostics_zip(
    output_path: &Path,
    status: &SystemStatus,
    service_logs: &[String],
) -> Result<(), DiagnosticsError> {
    let custom_domains: Vec<String> = status
        .custom_domains
        .iter()
        .map(|d| d.domain.clone())
        .collect();

    // Build a scrubbed clone of SystemStatus
    let mut scrubbed = status.clone();
    for (idx, d) in scrubbed.custom_domains.iter_mut().enumerate() {
        d.domain = format!("[REDACTED_CUSTOM_DOMAIN_{}]", idx + 1);
    }
    for (idx, srv) in scrubbed.vpn_servers.iter_mut().enumerate() {
        srv.host = format!("[REDACTED_VPN_HOST_{}]", idx + 1);
        srv.name = format!("Server #{} ({})", idx + 1, srv.country_code);
    }
    if let Some(ref mut sub) = scrubbed.subscription {
        sub.title = "[REDACTED_SUBSCRIPTION]".to_string();
    }

    let manifest = json!({
        "app": "Reopen",
        "appVersion": status.app_version,
        "catalogVersion": status.catalog_version,
        "exportedAt": Utc::now().to_rfc3339(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "country": status.network.country_code,
        "isp": status.network.isp,
        "asn": status.network.asn,
        "bypassOn": status.bypass_on,
        "vpnOn": status.vpn_on,
        "whitelistMode": status.whitelist_mode,
        "offline": status.offline,
        "missingBinariesCount": status.missing_binaries.len(),
        "conflictsCount": status.conflicts.len(),
        "servicesCount": status.services.len(),
        "customDomainsCount": status.custom_domains.len(),
        "vpnServersCount": status.vpn_servers.len(),
    });

    let raw_status_json = serde_json::to_string_pretty(&scrubbed)?;
    let safe_status_json = redact_secrets(&raw_status_json, &custom_domains);

    let safe_logs = service_logs
        .iter()
        .map(|line| redact_secrets(line, &custom_domains))
        .collect::<Vec<_>>()
        .join("\n");

    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let file = File::create(output_path)?;
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o600);

    zip.start_file("manifest.json", opts)?;
    zip.write_all(serde_json::to_string_pretty(&manifest)?.as_bytes())?;

    zip.start_file("status.json", opts)?;
    zip.write_all(safe_status_json.as_bytes())?;

    zip.start_file("service.log", opts)?;
    zip.write_all(safe_logs.as_bytes())?;

    zip.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reopen_ipc::{
        AppSettings, CustomDomainEntry, NetworkProfileSummary, ServiceRoute, ServiceState,
        SubscriptionInfo, VpnServerSummary,
    };
    use std::collections::BTreeMap;
    use std::io::Read;
    use zip::ZipArchive;

    #[test]
    fn diagnostics_zip_contains_zero_vpn_secrets_or_custom_domains() {
        let secret_uuid = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";
        let secret_pbk = "SUPER_SECRET_REALITY_PBK_999";
        let secret_host = "private-vpn-edge-42.secretcorp.net";
        let secret_domain = "my-private-intranet.example";

        let status = SystemStatus {
            bypass_on: true,
            vpn_on: true,
            vpn_configured: true,
            scanning: false,
            first_run: false,
            offline: false,
            whitelist_mode: false,
            game_pause_active: None,
            missing_binaries: vec![],
            conflicts: vec![],
            network: NetworkProfileSummary {
                profile_id: "deadbeef".into(),
                country_code: "VN".into(),
                isp: "VNPT".into(),
                asn: Some(45899),
                last_scan_at: Some(Utc::now()),
                is_new_network: false,
            },
            services: BTreeMap::new(),
            custom_domains: vec![CustomDomainEntry {
                domain: secret_domain.into(),
                route: ServiceRoute::Bypass,
                enabled: true,
                state: ServiceState::Ok,
                strategy_id: Some("tls-t0-multisplit-midsld".into()),
            }],
            vpn_servers: vec![VpnServerSummary {
                id: "srv-1".into(),
                name: "Secret Personal Node".into(),
                country_code: "NL".into(),
                host: secret_host.into(),
                protocol: "VLESS Reality".into(),
                ping_ms: Some(42),
                selected: true,
            }],
            subscription: Some(SubscriptionInfo {
                id: "sub1".into(),
                title: "Private VIP Subscription".into(),
                remaining_bytes: Some(1000),
                total_bytes: Some(2000),
                expire_at: None,
                expired: false,
            }),
            settings: AppSettings::default(),
            app_version: "0.1.0".into(),
            catalog_version: "2026-11-28".into(),
            bypass_error: None,
            vpn_error: None,
        };

        let raw_logs = vec![
            format!("connecting vless://{secret_uuid}@{secret_host}:443?pbk={secret_pbk}&sid=01#Node"),
            format!("custom hostlist updated with {secret_domain}"),
            "bypass active on VNPT".to_string(),
        ];

        let tmp = std::env::temp_dir().join("reopen-test-diag-verify.zip");
        export_diagnostics_zip(&tmp, &status, &raw_logs).unwrap();

        let file = File::open(&tmp).unwrap();
        let mut archive = ZipArchive::new(file).unwrap();
        assert_eq!(archive.len(), 3);

        let mut all_text = String::new();
        for i in 0..archive.len() {
            let mut entry = archive.by_index(i).unwrap();
            let mut buf = String::new();
            entry.read_to_string(&mut buf).unwrap();
            all_text.push_str(&buf);
            all_text.push('\n');
        }
        let _ = std::fs::remove_file(&tmp);

        // Section 15 DoD grep check: ZERO leaked secrets or custom domains anywhere in zip
        assert!(!all_text.contains(secret_uuid), "UUID leaked into diagnostics zip!");
        assert!(!all_text.contains(secret_pbk), "Reality pbk leaked into diagnostics zip!");
        assert!(!all_text.contains(secret_host), "VPN host leaked into diagnostics zip!");
        assert!(!all_text.contains(secret_domain), "Custom domain leaked into diagnostics zip!");
        assert!(!all_text.contains("Private VIP Subscription"), "Subscription title leaked!");
        assert!(all_text.contains("VNPT"));
        assert!(all_text.contains("[REDACTED"));
    }
}
