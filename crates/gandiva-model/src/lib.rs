use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

pub mod claude;
pub use claude::{ClaudeConfig, ClaudeModelBackend};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    pub fn user(content: impl Into<String>) -> Self {
        ChatMessage {
            role: "user".to_string(),
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatRequest {
    pub messages: Vec<ChatMessage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatResponse {
    pub content: String,
}

/// Abstraction over "whatever model decides the next agent action". Agents
/// depend only on this trait, so the backend (HTTP call to a self-hosted
/// model, in-process inference, etc.) can be swapped in later without
/// touching agent code.
#[async_trait]
pub trait ModelBackend: Send + Sync {
    async fn complete(&self, request: ChatRequest) -> anyhow::Result<ChatResponse>;
}

/// Deterministic backend for the M0 vertical slice: returns canned responses
/// from a fixed script, in order, cycling once exhausted. Lets the pipeline
/// run reproducibly without a real model wired up yet.
pub struct StubModelBackend {
    script: Mutex<Vec<String>>,
    cursor: Mutex<usize>,
}

impl StubModelBackend {
    pub fn with_responses(responses: Vec<impl Into<String>>) -> Self {
        StubModelBackend {
            script: Mutex::new(responses.into_iter().map(Into::into).collect()),
            cursor: Mutex::new(0),
        }
    }
}

#[async_trait]
impl ModelBackend for StubModelBackend {
    async fn complete(&self, _request: ChatRequest) -> anyhow::Result<ChatResponse> {
        let script = self.script.lock().unwrap();
        if script.is_empty() {
            return Ok(ChatResponse {
                content: String::new(),
            });
        }
        let mut cursor = self.cursor.lock().unwrap();
        let content = script[*cursor % script.len()].clone();
        *cursor += 1;
        Ok(ChatResponse { content })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cycles_through_scripted_responses() {
        let backend = StubModelBackend::with_responses(vec!["a", "b"]);
        let req = ChatRequest {
            messages: vec![ChatMessage::user("hi")],
        };
        assert_eq!(backend.complete(req.clone()).await.unwrap().content, "a");
        assert_eq!(backend.complete(req.clone()).await.unwrap().content, "b");
        assert_eq!(backend.complete(req).await.unwrap().content, "a");
    }
}
