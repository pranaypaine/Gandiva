use std::fs;
use std::path::{Path, PathBuf};

use crate::finding::Finding;

/// JSON-file-backed persistence for findings. Swappable for a real database
/// later without touching agent code, since agents only ever see `Finding`s.
#[derive(Debug)]
pub struct FindingsStore {
    path: PathBuf,
    findings: Vec<Finding>,
}

impl FindingsStore {
    /// Loads findings from `path` if it exists, otherwise starts empty.
    pub fn load_or_create(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let findings = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            if raw.trim().is_empty() {
                Vec::new()
            } else {
                serde_json::from_str(&raw)?
            }
        } else {
            Vec::new()
        };
        Ok(FindingsStore { path, findings })
    }

    pub fn add(&mut self, finding: Finding) {
        self.findings.push(finding);
    }

    pub fn all(&self) -> &[Finding] {
        &self.findings
    }

    pub fn save(&self) -> anyhow::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let raw = serde_json::to_string_pretty(&self.findings)?;
        fs::write(&self.path, raw)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Category, Severity};

    #[test]
    fn round_trips_findings_through_disk() {
        let dir = tempdir();
        let path = dir.join("findings.json");

        let mut store = FindingsStore::load_or_create(&path).unwrap();
        store.add(Finding::new(
            "http://localhost:3000",
            Category::Xss,
            Severity::Medium,
            "Reflected XSS in search",
            "payload reflected unescaped",
            vec!["GET /search?q=<script>".to_string()],
        ));
        store.save().unwrap();

        let reloaded = FindingsStore::load_or_create(&path).unwrap();
        assert_eq!(reloaded.all().len(), 1);
        assert_eq!(reloaded.all()[0].title, "Reflected XSS in search");

        fs::remove_dir_all(&dir).ok();
    }

    fn tempdir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gandiva-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }
}
