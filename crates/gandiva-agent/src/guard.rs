use gandiva_core::{Scope, ScopeViolation};
use tracing::warn;

/// Every agent action that touches the network must call this first. Logs
/// and rejects out-of-scope attempts instead of executing them.
pub fn enforce_scope(scope: &Scope, host: &str) -> Result<(), ScopeViolation> {
    match scope.check(host) {
        Ok(()) => Ok(()),
        Err(violation) => {
            warn!(
                host = %violation.host,
                allowed = %violation.allowed,
                "blocked out-of-scope action"
            );
            Err(violation)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_in_scope_host() {
        let scope = Scope::parse("localhost,127.0.0.1");
        assert!(enforce_scope(&scope, "localhost:3000").is_ok());
    }

    #[test]
    fn blocks_out_of_scope_host() {
        let scope = Scope::parse("localhost,127.0.0.1");
        assert!(enforce_scope(&scope, "evil.example.com").is_err());
    }
}
