//! Live Anthropic Messages API backend for [`ModelBackend`].
//!
//! Rust has no official Anthropic SDK, so this talks to the Messages API over
//! raw HTTP with `reqwest`. It is a drop-in replacement for
//! [`crate::StubModelBackend`]: the agent pipeline depends only on the
//! [`ModelBackend`] trait, so wiring this in changes no agent code.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{ChatRequest, ChatResponse, ModelBackend};

const DEFAULT_BASE_URL: &str = "https://api.anthropic.com";
const DEFAULT_MODEL: &str = "claude-opus-5-5";
const ANTHROPIC_VERSION: &str = "2023-06-01";
const DEFAULT_MAX_TOKENS: u32 = 1024;

/// A fixed operator channel for the agent's decisioning calls. Kept terse so
/// the model answers with a single actionable token where asked.
const SYSTEM_PROMPT: &str =
    "You are the decisioning core of Gandiva, an authorized penetration-testing \
tool operating strictly within an operator-defined scope. You help decide which checks \
to run and how to interpret results. Be precise and concise. When asked for a one-word \
verdict such as 'run' or 'skip', reply with exactly that word and nothing else.";

/// Configuration for [`ClaudeModelBackend`], usually built via
/// [`ClaudeModelBackend::from_env`].
#[derive(Debug, Clone)]
pub struct ClaudeConfig {
    pub api_key: String,
    pub model: String,
    pub base_url: String,
    pub max_tokens: u32,
}

impl ClaudeConfig {
    /// Reads configuration from the environment. Returns `None` when no API
    /// key is set, which the CLI uses to fall back to the deterministic stub
    /// rather than failing a scan.
    ///
    /// - `ANTHROPIC_API_KEY` (required)
    /// - `GANDIVA_MODEL` (optional, default `claude-opus-5-5`)
    /// - `ANTHROPIC_BASE_URL` (optional, default `https://api.anthropic.com`)
    pub fn from_env() -> Option<Self> {
        let api_key = std::env::var("ANTHROPIC_API_KEY").ok()?;
        if api_key.trim().is_empty() {
            return None;
        }
        Some(ClaudeConfig {
            api_key,
            model: std::env::var("GANDIVA_MODEL").unwrap_or_else(|_| DEFAULT_MODEL.to_string()),
            base_url: std::env::var("ANTHROPIC_BASE_URL")
                .unwrap_or_else(|_| DEFAULT_BASE_URL.to_string()),
            max_tokens: DEFAULT_MAX_TOKENS,
        })
    }
}

/// Calls the Anthropic Messages API to drive agent decisions.
pub struct ClaudeModelBackend {
    http: reqwest::Client,
    config: ClaudeConfig,
}

impl ClaudeModelBackend {
    pub fn new(config: ClaudeConfig) -> Self {
        ClaudeModelBackend {
            http: reqwest::Client::new(),
            config,
        }
    }

    /// Convenience constructor: `Some(backend)` when an API key is present,
    /// `None` otherwise (caller falls back to the stub).
    pub fn from_env() -> Option<Self> {
        ClaudeConfig::from_env().map(Self::new)
    }

    pub fn with_http(config: ClaudeConfig, http: reqwest::Client) -> Self {
        ClaudeModelBackend { http, config }
    }
}

#[derive(Serialize)]
struct ApiMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Serialize)]
struct ApiRequest<'a> {
    model: &'a str,
    max_tokens: u32,
    system: &'a str,
    messages: Vec<ApiMessage<'a>>,
}

#[derive(Deserialize)]
struct ApiResponse {
    #[serde(default)]
    content: Vec<ContentBlock>,
    #[serde(default)]
    stop_reason: Option<String>,
}

#[derive(Deserialize)]
struct ContentBlock {
    #[serde(rename = "type")]
    block_type: String,
    #[serde(default)]
    text: String,
}

impl ApiResponse {
    /// Concatenates the `text` blocks, skipping `thinking` and other
    /// non-text block types.
    fn text(&self) -> String {
        self.content
            .iter()
            .filter(|b| b.block_type == "text")
            .map(|b| b.text.as_str())
            .collect::<Vec<_>>()
            .join("")
    }
}

#[async_trait]
impl ModelBackend for ClaudeModelBackend {
    async fn complete(&self, request: ChatRequest) -> anyhow::Result<ChatResponse> {
        let messages: Vec<ApiMessage> = request
            .messages
            .iter()
            .map(|m| ApiMessage {
                role: m.role.as_str(),
                content: m.content.as_str(),
            })
            .collect();

        let body = ApiRequest {
            model: &self.config.model,
            max_tokens: self.config.max_tokens,
            system: SYSTEM_PROMPT,
            messages,
        };

        let resp = self
            .http
            .post(format!("{}/v1/messages", self.config.base_url))
            .header("x-api-key", &self.config.api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .header("content-type", "application/json")
            .json(&body)
            .send()
            .await?;

        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            anyhow::bail!("Anthropic API returned {status}: {text}");
        }

        let parsed: ApiResponse = serde_json::from_str(&text).map_err(|e| {
            anyhow::anyhow!("failed to parse Anthropic response: {e}; body: {text}")
        })?;

        if parsed.stop_reason.as_deref() == Some("refusal") {
            warn!("model declined the decisioning request (refusal)");
        }

        Ok(ChatResponse {
            content: parsed.text(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_env_none_without_key() {
        // Snapshot and clear the key so the test is deterministic regardless
        // of the developer's environment.
        let saved = std::env::var("ANTHROPIC_API_KEY").ok();
        std::env::remove_var("ANTHROPIC_API_KEY");
        assert!(ClaudeConfig::from_env().is_none());
        if let Some(v) = saved {
            std::env::set_var("ANTHROPIC_API_KEY", v);
        }
    }

    #[test]
    fn response_extracts_text_and_skips_thinking() {
        let raw = r#"{
            "content": [
                {"type": "thinking", "thinking": "the user wants a verdict"},
                {"type": "text", "text": "run"}
            ],
            "stop_reason": "end_turn"
        }"#;
        let parsed: ApiResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.text(), "run");
    }

    #[test]
    fn response_concatenates_multiple_text_blocks() {
        let raw = r#"{"content":[{"type":"text","text":"ru"},{"type":"text","text":"n"}]}"#;
        let parsed: ApiResponse = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.text(), "run");
    }
}
