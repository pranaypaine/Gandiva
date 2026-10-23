use url::Url;

/// A parsed engagement target: the full URL plus the bare host (and port,
/// when present) used for scope checks and raw TCP connects.
#[derive(Debug, Clone)]
pub struct ParsedTarget {
    pub url: Url,
    pub host: String,
    pub port: Option<u16>,
}

impl ParsedTarget {
    /// Host string used for scope matching, e.g. "localhost" or "localhost:3000".
    pub fn host_for_scope(&self) -> String {
        match self.port {
            Some(port) => format!("{}:{}", self.host, port),
            None => self.host.clone(),
        }
    }
}

/// Accepts a bare host, "host:port", or a full URL and normalizes it into a
/// `ParsedTarget`. Bare inputs are assumed to be `http://`.
pub fn parse_target(target: &str) -> anyhow::Result<ParsedTarget> {
    let url = if target.contains("://") {
        Url::parse(target)?
    } else {
        Url::parse(&format!("http://{target}"))?
    };

    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("target '{target}' has no host"))?
        .to_string();
    let port = url.port();

    Ok(ParsedTarget { url, host, port })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bare_host_port() {
        let parsed = parse_target("localhost:3000").unwrap();
        assert_eq!(parsed.host, "localhost");
        assert_eq!(parsed.port, Some(3000));
        assert_eq!(parsed.host_for_scope(), "localhost:3000");
    }

    #[test]
    fn parses_full_url() {
        let parsed = parse_target("http://127.0.0.1:3000/").unwrap();
        assert_eq!(parsed.host, "127.0.0.1");
        assert_eq!(parsed.port, Some(3000));
    }
}
