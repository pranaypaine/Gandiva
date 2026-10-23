use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Builds the `reqwest::Client` every agent uses. Bounded connect/request
/// timeouts are essential once targets can be expanded from a CIDR block —
/// most expanded hosts won't be listening, and without a timeout each dead
/// host would hang for the OS-level TCP timeout (60s+) instead of failing
/// fast, defeating the point of bounded-parallel scanning.
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .build()
        .expect("reqwest client config is valid")
}
