use regex::Regex;
use std::sync::OnceLock;

/// Scrubs VPN URIs, UUIDs, passwords, keys, tokens, and optional custom domains
/// so no secrets ever leak into logs, diagnostics, or telemetry (Section 3.6 & 11).
pub fn redact_secrets(input: &str, custom_domains: &[String]) -> String {
    static URI_RE: OnceLock<Regex> = OnceLock::new();
    static UUID_RE: OnceLock<Regex> = OnceLock::new();
    static KV_SECRET_RE: OnceLock<Regex> = OnceLock::new();

    let uri_re = URI_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:vless|vmess|trojan|ss|hysteria2|hy2|tuic|wireguard|happ)://[^\s\x22'<>]+")
            .unwrap()
    });
    let uuid_re = UUID_RE.get_or_init(|| {
        Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b").unwrap()
    });
    let kv_re = KV_SECRET_RE.get_or_init(|| {
        Regex::new(r#"(?i)("?(?:password|uuid|private_key|pre_shared_key|obfs_password|public_key|short_id|pbk|sid|token)"?\s*[:=]\s*"?)([^"\s,&;\}]+)"#)
            .unwrap()
    });

    let step1 = uri_re.replace_all(input, "[REDACTED_VPN_URI]");
    let step2 = kv_re.replace_all(&step1, "${1}[REDACTED]");
    let mut out = uuid_re.replace_all(&step2, "[REDACTED_UUID]").into_owned();

    for domain in custom_domains {
        let d = domain.trim();
        if d.len() >= 3 {
            out = out.replace(d, "[REDACTED_DOMAIN]");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_all_vpn_schemes_and_secrets() {
        let raw = concat!(
            "Importing vless://12345678-1234-1234-1234-1234567890ab@vpn.example.com:443?pbk=SECRETKEY&sid=deadbeef#MyServer\n",
            "password=supersecret123 uuid: 11111111-2222-3333-4444-555555555555\n",
            "User visited my-private-site.example.org"
        );
        let cleaned = redact_secrets(raw, &["my-private-site.example.org".to_string()]);
        assert!(!cleaned.contains("12345678-1234"));
        assert!(!cleaned.contains("SECRETKEY"));
        assert!(!cleaned.contains("supersecret123"));
        assert!(!cleaned.contains("11111111-2222"));
        assert!(!cleaned.contains("my-private-site.example.org"));
        assert!(cleaned.contains("[REDACTED_VPN_URI]"));
        assert!(cleaned.contains("[REDACTED_DOMAIN]"));
    }
}
