//! Reopen core library: strategies, domain validation, DNS snapshots,
//! scanner & classifier, VPN link/subscription parsers, sing-box config generator,
//! catalog signature verification, and diagnostics redaction.

pub mod dns;
pub mod domain;
pub mod integrity;
pub mod redact;
pub mod strategy;

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_version_is_present() {
        assert!(!CORE_VERSION.is_empty());
    }
}
