//! Reopen core library: strategies, domain validation, DNS snapshots,
//! scanner & classifier, network profiles, VPN link/subscription parsers,
//! sing-box config generator, catalog verification, and diagnostics redaction.

pub mod catalog;
pub mod diagnostics;
pub mod dns;
pub mod domain;
pub mod download;
pub mod files;
pub mod integrity;
pub mod probe;
pub mod profiles;
pub mod redact;
pub mod scanner;
pub mod singbox;
pub mod strategy;
pub mod updater;
pub mod vpn_parser;

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_version_is_present() {
        assert!(!CORE_VERSION.is_empty());
    }
}
