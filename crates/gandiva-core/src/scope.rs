use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use ipnetwork::Ipv4Network;

/// A hard allow-list boundary. Every network-touching agent action must be
/// checked against this before it executes — this is the one guardrail that
/// must never be bypassed, even in a thin slice.
#[derive(Debug, Clone)]
pub struct Scope {
    patterns: Vec<String>,
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("host '{host}' is out of scope (allowed: {allowed})")]
pub struct ScopeViolation {
    pub host: String,
    pub allowed: String,
}

impl Scope {
    /// Parse a comma-separated list of patterns, e.g. "127.0.0.1,localhost,*.example.com".
    pub fn parse(spec: &str) -> Self {
        let patterns = spec
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Scope { patterns }
    }

    pub fn from_patterns(patterns: Vec<String>) -> Self {
        Scope {
            patterns: patterns
                .into_iter()
                .map(|p| p.to_ascii_lowercase())
                .collect(),
        }
    }

    /// Returns Ok(()) if `host` (a hostname or IP, optionally with a port,
    /// e.g. "localhost:3000") is covered by this scope, otherwise a
    /// ScopeViolation describing why it was rejected.
    pub fn check(&self, host: &str) -> Result<(), ScopeViolation> {
        if self.is_in_scope(host) {
            Ok(())
        } else {
            Err(ScopeViolation {
                host: host.to_string(),
                allowed: self.patterns.join(", "),
            })
        }
    }

    pub fn is_in_scope(&self, host: &str) -> bool {
        let host_no_port = host.split(':').next().unwrap_or(host).to_ascii_lowercase();
        let host_ip = Ipv4Addr::from_str(&host_no_port).ok();

        self.patterns.iter().any(|pattern| {
            if let (Some(network), Some(ip)) = (Ipv4Network::from_str(pattern).ok(), host_ip) {
                return network.contains(ip);
            }
            if let Some(suffix) = pattern.strip_prefix("*.") {
                host_no_port == suffix || host_no_port.ends_with(&format!(".{suffix}"))
            } else {
                host_no_port == *pattern
            }
        })
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.patterns.join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_host_in_scope() {
        let scope = Scope::parse("127.0.0.1,localhost");
        assert!(scope.is_in_scope("localhost"));
        assert!(scope.is_in_scope("127.0.0.1"));
    }

    #[test]
    fn host_with_port_in_scope() {
        let scope = Scope::parse("localhost");
        assert!(scope.is_in_scope("localhost:3000"));
    }

    #[test]
    fn out_of_scope_host_rejected() {
        let scope = Scope::parse("127.0.0.1,localhost");
        assert!(!scope.is_in_scope("example.com"));
        assert!(scope.check("example.com").is_err());
    }

    #[test]
    fn wildcard_subdomain_in_scope() {
        let scope = Scope::parse("*.example.com");
        assert!(scope.is_in_scope("api.example.com"));
        assert!(scope.is_in_scope("example.com"));
        assert!(!scope.is_in_scope("api.evil.com"));
    }

    #[test]
    fn cidr_pattern_matches_ip_in_range() {
        let scope = Scope::parse("10.0.0.0/24");
        assert!(scope.is_in_scope("10.0.0.5"));
        assert!(scope.is_in_scope("10.0.0.5:8080"));
        assert!(!scope.is_in_scope("10.0.1.5"));
    }

    #[test]
    fn check_returns_violation_with_details() {
        let scope = Scope::parse("localhost");
        let err = scope.check("8.8.8.8").unwrap_err();
        assert_eq!(err.host, "8.8.8.8");
        assert_eq!(err.allowed, "localhost");
    }
}
