use crate::domain::validate_custom_domain;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

pub const EMBEDDED_SERVICES_JSON: &str = include_str!("../../../catalogs/services.json");

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("failed to parse services catalog JSON: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("catalog validation error: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalizedName {
    pub ru: String,
    pub en: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegionBlockInfo {
    pub block: String,
    pub since: String,
    pub source: String,
    #[serde(default)]
    pub pin_rank: Option<u32>,
}

impl RegionBlockInfo {
    pub fn is_vpn_only(&self) -> bool {
        matches!(self.block.as_str(), "ip_block" | "geo_block")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogService {
    pub id: String,
    pub name: LocalizedName,
    pub icon: String,
    pub category: String,
    pub regions: BTreeMap<String, RegionBlockInfo>,
    pub infra_group: String,
    pub domains: Vec<String>,
    pub test_endpoints: Vec<String>,
    pub protocols: Vec<String>,
    #[serde(default)]
    pub throttle_kbps: Option<u32>,
}

impl CatalogService {
    pub fn is_vpn_only_for(&self, region: &str) -> bool {
        self.regions
            .get(region)
            .map(|r| r.is_vpn_only())
            .unwrap_or(false)
    }

    pub fn pin_rank_for(&self, region: &str) -> Option<u32> {
        self.regions.get(region).and_then(|r| r.pin_rank)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceCatalog {
    pub schema_version: u32,
    pub version: String,
    pub generated_at: String,
    pub supported_regions: Vec<String>,
    #[serde(default)]
    pub infra_groups: BTreeMap<String, serde_json::Value>,
    pub services: Vec<CatalogService>,
}

const VALID_CATEGORIES: &[&str] = &[
    "social",
    "messengers",
    "video",
    "music",
    "games",
    "ai",
    "work",
    "dev",
    "news",
    "other",
];

const VALID_BLOCKS: &[&str] = &[
    "dpi_sni",
    "dns",
    "ip_block",
    "geo_block",
    "throttle",
    "freeze",
];

pub fn load_embedded_catalog() -> Result<ServiceCatalog, CatalogError> {
    parse_and_validate_catalog(EMBEDDED_SERVICES_JSON)
}

pub fn parse_and_validate_catalog(raw: &str) -> Result<ServiceCatalog, CatalogError> {
    let catalog: ServiceCatalog = serde_json::from_str(raw)?;
    validate_catalog(&catalog)?;
    Ok(catalog)
}

pub fn validate_catalog(catalog: &ServiceCatalog) -> Result<(), CatalogError> {
    if catalog.schema_version != 1 {
        return Err(CatalogError::Validation(format!(
            "unsupported schemaVersion {}",
            catalog.schema_version
        )));
    }
    let mut seen_ids = BTreeSet::new();
    for svc in &catalog.services {
        if svc.id.trim().is_empty() || !seen_ids.insert(svc.id.clone()) {
            return Err(CatalogError::Validation(format!(
                "duplicate or empty service id: {}",
                svc.id
            )));
        }
        if svc.name.ru.trim().is_empty() || svc.name.en.trim().is_empty() {
            return Err(CatalogError::Validation(format!(
                "service {} missing ru or en localized name",
                svc.id
            )));
        }
        if !VALID_CATEGORIES.contains(&svc.category.as_str()) {
            return Err(CatalogError::Validation(format!(
                "service {} has invalid category {}",
                svc.id, svc.category
            )));
        }
        if svc.regions.is_empty() {
            return Err(CatalogError::Validation(format!(
                "service {} has no region entries",
                svc.id
            )));
        }
        for (region, info) in &svc.regions {
            if region.len() != 2 || !region.chars().all(|c| c.is_ascii_uppercase()) {
                return Err(CatalogError::Validation(format!(
                    "service {} has invalid region code {}",
                    svc.id, region
                )));
            }
            if !VALID_BLOCKS.contains(&info.block.as_str()) {
                return Err(CatalogError::Validation(format!(
                    "service {} region {} has invalid block type {}",
                    svc.id, region, info.block
                )));
            }
            if info.since.trim().is_empty() || info.source.trim().is_empty() {
                return Err(CatalogError::Validation(format!(
                    "service {} region {} missing since or source",
                    svc.id, region
                )));
            }
        }
        if svc.domains.is_empty() {
            return Err(CatalogError::Validation(format!(
                "service {} has empty domains list",
                svc.id
            )));
        }
        for d in &svc.domains {
            validate_custom_domain(d).map_err(|e| {
                CatalogError::Validation(format!("service {} domain {}: {}", svc.id, d, e))
            })?;
        }
        if svc.test_endpoints.is_empty()
            || !svc
                .test_endpoints
                .iter()
                .all(|u| u.starts_with("https://") || u.starts_with("http://"))
        {
            return Err(CatalogError::Validation(format!(
                "service {} has invalid testEndpoints",
                svc.id
            )));
        }
    }
    Ok(())
}

impl ServiceCatalog {
    pub fn services_for_region(&self, region: &str) -> Vec<&CatalogService> {
        let mut out: Vec<&CatalogService> = self
            .services
            .iter()
            .filter(|s| s.regions.contains_key(region))
            .collect();
        out.sort_by_key(|s| s.pin_rank_for(region).unwrap_or(9999));
        out
    }

    pub fn default_pinned_for_region(&self, region: &str) -> Vec<&CatalogService> {
        self.services_for_region(region)
            .into_iter()
            .filter(|s| s.pin_rank_for(region).map(|r| r <= 6).unwrap_or(false))
            .take(6)
            .collect()
    }

    /// Groups services in a region by `infraGroup` so the scanner can pick one shared
    /// strategy per CDN/infrastructure group before verifying individual services (Section 6.3).
    pub fn group_by_infra(&self, region: &str) -> BTreeMap<String, Vec<&CatalogService>> {
        let mut grouped: BTreeMap<String, Vec<&CatalogService>> = BTreeMap::new();
        for svc in self.services_for_region(region) {
            grouped
                .entry(svc.infra_group.clone())
                .or_default()
                .push(svc);
        }
        grouped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_catalog_passes_all_schema_invariants_for_ru_and_vn() {
        let cat = load_embedded_catalog().expect("embedded catalog must be valid");
        let ru = cat.services_for_region("RU");
        let vn = cat.services_for_region("VN");

        // Section 6.1: 50-100 verified services per country
        assert!(
            (50..=100).contains(&ru.len()),
            "RU service count must be 50-100, got {}",
            ru.len()
        );
        assert!(
            (50..=100).contains(&vn.len()),
            "VN service count must be 50-100, got {}",
            vn.len()
        );

        let ru_pinned = cat.default_pinned_for_region("RU");
        let vn_pinned = cat.default_pinned_for_region("VN");
        assert_eq!(ru_pinned.len(), 6, "RU must have 6 default pinned services");
        assert_eq!(vn_pinned.len(), 6, "VN must have 6 default pinned services");

        // Steam must be #1 pinned in Vietnam (live verified target)
        assert_eq!(vn_pinned[0].id, "steam");
        assert!(!vn_pinned[0].is_vpn_only_for("VN"));

        // YouTube must be #1 pinned in Russia
        assert_eq!(ru_pinned[0].id, "youtube");
    }

    #[test]
    fn groups_services_by_infra_group() {
        let cat = load_embedded_catalog().unwrap();
        let groups = cat.group_by_infra("RU");
        assert!(groups.contains_key("meta"));
        assert!(groups.contains_key("google"));
        assert!(groups.contains_key("cloudflare"));
        assert!(groups["meta"].len() >= 3);
    }
}
