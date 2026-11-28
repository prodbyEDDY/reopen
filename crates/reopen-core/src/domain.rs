use regex::Regex;
use std::sync::OnceLock;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("empty domain")]
    Empty,
    #[error("domain exceeds 253 characters")]
    TooLong,
    #[error("invalid unicode/punycode domain")]
    InvalidIdn,
    #[error("domain contains forbidden characters or invalid format")]
    InvalidFormat,
    #[error("IP literals and local names are not allowed as custom domains")]
    NotPublicDomain,
}

/// Strictly validates and normalizes user-supplied custom domains (Section 3.3).
/// Converts IDN to punycode, enforces `^[a-z0-9.-]+$`, rejects whitespace, quotes,
/// paths, wildcards, IP addresses, and single-label hostnames.
pub fn validate_custom_domain(raw: &str) -> Result<String, DomainError> {
    static DOMAIN_RE: OnceLock<Regex> = OnceLock::new();
    let re = DOMAIN_RE.get_or_init(|| {
        Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
            .unwrap()
    });

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::Empty);
    }
    // Reject obvious URL/shell characters before IDNA normalization
    if trimmed.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '`' | ';' | '|' | '&' | '$' | '<' | '>' | '/' | '\\' | ':' | '*' | '?' | '#'
            )
    }) {
        return Err(DomainError::InvalidFormat);
    }

    let ascii = idna::domain_to_ascii(trimmed).map_err(|_| DomainError::InvalidIdn)?;
    let normalized = ascii.trim_end_matches('.').to_ascii_lowercase();
    if normalized.len() > 253 {
        return Err(DomainError::TooLong);
    }
    if !re.is_match(&normalized) {
        return Err(DomainError::InvalidFormat);
    }
    // Reject pure IPv4 strings or localhost/local domains
    if normalized.parse::<std::net::Ipv4Addr>().is_ok()
        || normalized == "localhost"
        || normalized.ends_with(".local")
        || normalized.ends_with(".localhost")
    {
        return Err(DomainError::NotPublicDomain);
    }
    // TLD must have at least 2 alphabetic or punycode chars
    let tld = normalized.rsplit('.').next().unwrap_or("");
    if tld.len() < 2 || tld.chars().all(|c| c.is_ascii_digit()) {
        return Err(DomainError::InvalidFormat);
    }

    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_ascii_and_idn_domains() {
        assert_eq!(validate_custom_domain("Example.COM").unwrap(), "example.com");
        assert_eq!(validate_custom_domain("sub.x.com").unwrap(), "sub.x.com");
        assert_eq!(validate_custom_domain("пример.рф").unwrap(), "xn--e1afmkfd.xn--p1ai");
    }

    #[test]
    fn rejects_injection_and_garbage_inputs() {
        let bad = [
            "",
            "   ",
            "example.com; calc.exe",
            "example.com\" --lua-init=evil",
            "https://example.com",
            "example.com/path",
            "*.example.com",
            "../hostlist.txt",
            "127.0.0.1",
            "1.1.1.1",
            "localhost",
            "printer.local",
            "singlelabel",
            "-bad.com",
            "bad-.com",
            "a..b.com",
        ];
        for b in bad {
            assert!(
                validate_custom_domain(b).is_err(),
                "expected rejection for {:?}",
                b
            );
        }
    }
}
