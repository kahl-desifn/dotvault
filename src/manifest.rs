//! The manifest: what the vault holds, in plain text, so a diff is readable.
//!
//! File contents are encrypted; names and hashes are not. A dotfiles repository
//! that hides which files it tracks is not reviewable.

use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// One tracked file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Path the file is restored to, relative to the destination root.
    pub target: String,
    /// Name of the encrypted blob inside the vault's `store/` directory.
    pub blob: String,
    /// SHA-256 of the plaintext, so a restore can prove what it wrote.
    pub sha256: String,
    /// Unix mode bits, when the file had them.
    pub mode: Option<u32>,
}

/// The whole manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// Format version, so a future change can migrate instead of guessing.
    pub version: u32,
    /// The `age` recipient this vault is encrypted for.
    pub recipient: String,
    /// Tracked files, sorted by target.
    pub files: Vec<Entry>,
}

impl Manifest {
    /// A new, empty manifest for `recipient`.
    #[must_use]
    pub fn new(recipient: String) -> Self {
        Self {
            version: 1,
            recipient,
            files: Vec::new(),
        }
    }

    /// Read a manifest from a vault directory.
    ///
    /// # Errors
    ///
    /// Returns an error when the file is missing or not a manifest.
    pub fn load(vault: &Path) -> Result<Self> {
        let path = vault.join("dotvault.json");
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {} (is this a vault?)", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    /// Write the manifest into a vault directory.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be written.
    pub fn save(&self, vault: &Path) -> Result<()> {
        let path = vault.join("dotvault.json");
        let text = serde_json::to_string_pretty(self)?;
        std::fs::write(&path, format!("{text}\n"))
            .with_context(|| format!("writing {}", path.display()))
    }

    /// Add or replace the entry for a target.
    pub fn upsert(&mut self, entry: Entry) {
        self.files
            .retain(|existing| existing.target != entry.target);
        self.files.push(entry);
        self.files.sort_by(|a, b| a.target.cmp(&b.target));
    }

    /// Find an entry by target.
    #[must_use]
    pub fn entry(&self, target: &str) -> Option<&Entry> {
        self.files.iter().find(|entry| entry.target == target)
    }
}
