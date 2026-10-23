use std::net::Ipv4Addr;
use std::str::FromStr;

use ipnetwork::Ipv4Network;

enum Entry {
    Literal(String),
    Cidr(Ipv4Network),
}

fn usable_host_count(network: &Ipv4Network) -> usize {
    let size = network.size() as usize;
    if network.prefix() >= 31 {
        size
    } else {
        size.saturating_sub(2)
    }
}

fn usable_hosts(network: &Ipv4Network) -> impl Iterator<Item = Ipv4Addr> + '_ {
    let prefix = network.prefix();
    let network_addr = network.network();
    let broadcast_addr = network.broadcast();
    network
        .iter()
        .filter(move |ip| prefix >= 31 || (*ip != network_addr && *ip != broadcast_addr))
}

/// Expands a comma-separated target spec into individual host targets. Each
/// entry is either a literal host/URL (passed through unchanged) or an IPv4
/// CIDR block, which is expanded into its individual addresses. Hard-errors
/// if the total expanded count exceeds `max_hosts` — a safety cap against
/// accidental mass-scanning, computed before any expansion happens.
pub fn expand_targets(spec: &str, max_hosts: usize) -> anyhow::Result<Vec<String>> {
    let entries: Vec<&str> = spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    if entries.is_empty() {
        anyhow::bail!("target spec must contain at least one host or CIDR block");
    }

    let mut total = 0usize;
    let mut parsed_entries = Vec::with_capacity(entries.len());
    for entry in entries {
        if entry.contains('/') {
            let network = Ipv4Network::from_str(entry)
                .map_err(|e| anyhow::anyhow!("invalid CIDR block '{entry}': {e}"))?;
            total += usable_host_count(&network);
            parsed_entries.push(Entry::Cidr(network));
        } else {
            total += 1;
            parsed_entries.push(Entry::Literal(entry.to_string()));
        }
    }

    if total > max_hosts {
        anyhow::bail!(
            "target spec expands to {total} hosts, exceeding the safety cap of {max_hosts}"
        );
    }

    let mut targets = Vec::with_capacity(total);
    for entry in parsed_entries {
        match entry {
            Entry::Literal(host) => targets.push(host),
            Entry::Cidr(network) => targets.extend(usable_hosts(&network).map(|ip| ip.to_string())),
        }
    }
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passes_through_literal_host() {
        let targets = expand_targets("127.0.0.1:3000", 10).unwrap();
        assert_eq!(targets, vec!["127.0.0.1:3000"]);
    }

    #[test]
    fn expands_small_cidr_block() {
        let targets = expand_targets("10.0.0.0/30", 10).unwrap();
        assert_eq!(targets, vec!["10.0.0.1", "10.0.0.2"]);
    }

    #[test]
    fn rejects_cidr_exceeding_cap() {
        let err = expand_targets("10.0.0.0/8", 254).unwrap_err();
        assert!(err.to_string().contains("exceeding the safety cap"));
    }

    #[test]
    fn mixed_literal_and_cidr_list() {
        let targets = expand_targets("example.local,10.0.0.0/30", 10).unwrap();
        assert_eq!(targets, vec!["example.local", "10.0.0.1", "10.0.0.2"]);
    }
}
