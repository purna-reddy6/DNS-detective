//! `dns-config`: the typed configuration schema from Blueprint Section 18,
//! field-for-field. Not one of the blueprint's originally-named crates —
//! added so the Section 18 YAML has one shared, typed home rather than
//! duplicated `serde` structs in both `resolverd` and `authorityd`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("YAML parse error: {0}")]
    Yaml(#[from] serde_yaml::Error),
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ServerConfig {
    pub server: ServerSection,
    pub cache: CacheSection,
    pub security: SecuritySection,
    pub dnssec: DnssecSection,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ServerSection {
    pub listen_addresses: Vec<String>,
    pub ports: PortsSection,
    pub concurrency: ConcurrencySection,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct PortsSection {
    pub udp: u16,
    pub tcp: u16,
    pub dot: u16,
    pub doh: u16,
    pub doq: u16,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ConcurrencySection {
    pub thread_per_core: bool,
    pub io_uring_entries: u32,
    pub numa_nodes_binding: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct CacheSection {
    pub algorithm: String,
    pub max_memory_bytes: u64,
    pub positive_ttl_cap: u32,
    pub negative_ttl_cap: u32,
    pub prefetch_threshold_percent: u8,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct SecuritySection {
    pub dns_cookies: DnsCookiesSection,
    pub entropy_randomization: EntropyRandomizationSection,
    pub rate_limiting: RateLimitingSection,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct DnsCookiesSection {
    pub enabled: bool,
    pub secret_key_rotation_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct EntropyRandomizationSection {
    pub source_port_randomization: bool,
    pub txid_randomization: bool,
    pub case_randomization_0x20: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct RateLimitingSection {
    pub enabled: bool,
    pub queries_per_second_threshold: u32,
    pub subnet_ipv4_mask: u8,
    pub subnet_ipv6_mask: u8,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct DnssecSection {
    pub validation: String,
    pub trust_anchors: Vec<TrustAnchorConfig>,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct TrustAnchorConfig {
    pub zone: String,
    pub key_type: String,
    pub algorithm: u8,
    pub public_key: String,
}

impl Default for ServerConfig {
    /// Mirrors the Blueprint Section 18 example YAML verbatim.
    fn default() -> Self {
        ServerConfig {
            server: ServerSection {
                listen_addresses: vec!["0.0.0.0".to_string(), "::".to_string()],
                ports: PortsSection {
                    udp: 53,
                    tcp: 53,
                    dot: 853,
                    doh: 443,
                    doq: 853,
                },
                concurrency: ConcurrencySection {
                    thread_per_core: true,
                    io_uring_entries: 4096,
                    numa_nodes_binding: true,
                },
            },
            cache: CacheSection {
                algorithm: "2q".to_string(),
                max_memory_bytes: 4_294_967_296,
                positive_ttl_cap: 86_400,
                negative_ttl_cap: 10_800,
                prefetch_threshold_percent: 10,
            },
            security: SecuritySection {
                dns_cookies: DnsCookiesSection {
                    enabled: true,
                    secret_key_rotation_seconds: 86_400,
                },
                entropy_randomization: EntropyRandomizationSection {
                    source_port_randomization: true,
                    txid_randomization: true,
                    case_randomization_0x20: true,
                },
                rate_limiting: RateLimitingSection {
                    enabled: true,
                    queries_per_second_threshold: 1000,
                    subnet_ipv4_mask: 24,
                    subnet_ipv6_mask: 64,
                },
            },
            dnssec: DnssecSection {
                validation: "strict".to_string(),
                trust_anchors: vec![TrustAnchorConfig {
                    zone: ".".to_string(),
                    key_type: "KSK".to_string(),
                    algorithm: 13,
                    public_key: String::new(),
                }],
            },
        }
    }
}

impl ServerConfig {
    pub fn load(path: &str) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        Ok(serde_yaml::from_str(&content)?)
    }

    pub fn from_yaml_str(content: &str) -> Result<Self, ConfigError> {
        Ok(serde_yaml::from_str(content)?)
    }

    pub fn to_yaml_string(&self) -> Result<String, ConfigError> {
        Ok(serde_yaml::to_string(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The exact YAML block from Blueprint Section 18, verbatim.
    const SPEC_YAML: &str = r#"
server:
  listen_addresses:
    - 0.0.0.0
    - "::"
  ports:
    udp: 53
    tcp: 53
    dot: 853
    doh: 443
    doq: 853
  concurrency:
    thread_per_core: true
    io_uring_entries: 4096
    numa_nodes_binding: true

cache:
  algorithm: "2q"
  max_memory_bytes: 4294967296  # 4 GB shared memory boundary
  positive_ttl_cap: 86400       # 24 hours in seconds
  negative_ttl_cap: 10800       # 3 hours in seconds under RFC 2308
  prefetch_threshold_percent: 10

security:
  dns_cookies:
    enabled: true
    secret_key_rotation_seconds: 86400
  entropy_randomization:
    source_port_randomization: true
    txid_randomization: true
    case_randomization_0x20: true
  rate_limiting:
    enabled: true
    queries_per_second_threshold: 1000
    subnet_ipv4_mask: 24
    subnet_ipv6_mask: 64

dnssec:
  validation: strict
  trust_anchors:
    - zone: "."
      key_type: KSK
      algorithm: 13  # ECDSAP256SHA256
      public_key: "AgEAAtozXmCFW34s1Cea87LzJ/S..."
"#;

    #[test]
    fn deserializes_the_literal_spec_yaml() {
        let config = ServerConfig::from_yaml_str(SPEC_YAML).unwrap();
        assert_eq!(config.server.listen_addresses, vec!["0.0.0.0", "::"]);
        assert_eq!(config.server.ports.udp, 53);
        assert_eq!(config.server.ports.dot, 853);
        assert_eq!(config.server.ports.doh, 443);
        assert_eq!(config.server.ports.doq, 853);
        assert!(config.server.concurrency.thread_per_core);
        assert_eq!(config.server.concurrency.io_uring_entries, 4096);

        assert_eq!(config.cache.algorithm, "2q");
        assert_eq!(config.cache.max_memory_bytes, 4_294_967_296);
        assert_eq!(config.cache.positive_ttl_cap, 86_400);
        assert_eq!(config.cache.negative_ttl_cap, 10_800);
        assert_eq!(config.cache.prefetch_threshold_percent, 10);

        assert!(config.security.dns_cookies.enabled);
        assert_eq!(config.security.dns_cookies.secret_key_rotation_seconds, 86_400);
        assert!(config.security.entropy_randomization.source_port_randomization);
        assert!(config.security.entropy_randomization.txid_randomization);
        assert!(config.security.entropy_randomization.case_randomization_0x20);
        assert!(config.security.rate_limiting.enabled);
        assert_eq!(config.security.rate_limiting.queries_per_second_threshold, 1000);
        assert_eq!(config.security.rate_limiting.subnet_ipv4_mask, 24);
        assert_eq!(config.security.rate_limiting.subnet_ipv6_mask, 64);

        assert_eq!(config.dnssec.validation, "strict");
        assert_eq!(config.dnssec.trust_anchors.len(), 1);
        assert_eq!(config.dnssec.trust_anchors[0].zone, ".");
        assert_eq!(config.dnssec.trust_anchors[0].key_type, "KSK");
        assert_eq!(config.dnssec.trust_anchors[0].algorithm, 13);
    }

    #[test]
    fn serialize_then_deserialize_round_trip() {
        let original = ServerConfig::default();
        let yaml = original.to_yaml_string().unwrap();
        let round_tripped = ServerConfig::from_yaml_str(&yaml).unwrap();
        assert_eq!(original, round_tripped);
    }

    #[test]
    fn default_matches_the_spec_example_values() {
        let default_config = ServerConfig::default();
        let spec_config = ServerConfig::from_yaml_str(SPEC_YAML).unwrap();
        // Compare everything except the placeholder public_key, which the
        // default intentionally leaves empty (see trust_anchor.rs's own
        // "no compiled-in trust anchor" rationale -- the default here is a
        // template shape, not real key material).
        assert_eq!(default_config.server, spec_config.server);
        assert_eq!(default_config.cache, spec_config.cache);
        assert_eq!(default_config.security, spec_config.security);
        assert_eq!(default_config.dnssec.validation, spec_config.dnssec.validation);
        assert_eq!(default_config.dnssec.trust_anchors[0].zone, spec_config.dnssec.trust_anchors[0].zone);
        assert_eq!(default_config.dnssec.trust_anchors[0].algorithm, spec_config.dnssec.trust_anchors[0].algorithm);
    }
}
