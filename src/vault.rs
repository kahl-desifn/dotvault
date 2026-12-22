//! Adding files to a vault and getting them back out.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

use crate::crypto;
use crate::manifest::{Entry, Manifest};

/// A vault directory and its manifest.
#[derive(Debug, Clone)]
pub struct Vault {
    /// The vault directory.
    pub root: PathBuf,
    /// The manifest.
    pub manifest: Manifest,
}

impl Vault {
    /// Create a vault in `root`. When `identity` is `None` a keypair is
    /// generated and returned so the caller can show the secret once.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory cannot be created or already holds a
    /// vault.
    pub fn init(root: &Path, identity: Option<&str>) -> Result<(Self, Option<crypto::Keypair>)> {
        if root.join("dotvault.json").exists() {
            bail!("{} already holds a vault", root.display());
        }
        std::fs::create_dir_all(root.join("store"))
            .with_context(|| format!("creating {}", root.join("store").display()))?;
        let (recipient, keypair) = if let Some(text) = identity {
            let identity: age::x25519::Identity = text
                .trim()
                .parse()
                .map_err(|err| anyhow::anyhow!("not an age identity: {err}"))?;
            (identity.to_public().to_string(), None)
        } else {
            let keypair = crypto::generate()?;
            (keypair.recipient.clone(), Some(keypair))
        };
        let manifest = Manifest::new(recipient);
        manifest.save(root)?;
        Ok((
            Self {
                root: root.to_path_buf(),
                manifest,
            },
            keypair,
        ))
    }

    /// Open an existing vault.
    ///
    /// # Errors
    ///
    /// Returns an error when the manifest cannot be read.
    pub fn open(root: &Path) -> Result<Self> {
        Ok(Self {
            root: root.to_path_buf(),
            manifest: Manifest::load(root)?,
        })
    }

    /// Add one file: read it, hash it, encrypt it, record it.
    ///
    /// The target must stay inside the restore root; a vault that could write
    /// outside it would be a way to drop files anywhere the user can write.
    ///
    /// # Errors
    ///
    /// Returns an error when the file cannot be read or the blob written.
    pub fn add(&mut self, source: &Path, target: &str) -> Result<Entry> {
        validate_target(target)?;
        let plaintext =
            std::fs::read(source).with_context(|| format!("reading {}", source.display()))?;
        let digest = hex(&Sha256::digest(&plaintext));
        let ciphertext = crypto::encrypt(&plaintext, &self.manifest.recipient)?;
        let blob = format!("{digest}.age");
        std::fs::create_dir_all(self.root.join("store"))?;
        let blob_path = self.root.join("store").join(&blob);
        std::fs::write(&blob_path, &ciphertext)
            .with_context(|| format!("writing {}", blob_path.display()))?;
        let mode = mode_of(source);
        let entry = Entry {
            target: target.to_string(),
            blob,
            sha256: digest,
            mode,
        };
        self.manifest.upsert(entry.clone());
        self.manifest.save(&self.root)?;
        Ok(entry)
    }

    /// Decrypt one entry into `destination`, which is the root the target path
    /// is resolved against.
    ///
    /// # Errors
    ///
    /// Returns an error when the blob is missing, the identity cannot open it,
    /// or the plaintext does not match the recorded hash.
    pub fn restore_one(&self, target: &str, destination: &Path, identity: &str) -> Result<PathBuf> {
        // Checked again here: a manifest is a text file, and someone else's
        // manifest is exactly the case this has to survive.
        validate_target(target)?;
        let Some(entry) = self.manifest.entry(target) else {
            bail!("no entry for {target} in this vault");
        };
        let blob_path = self.root.join("store").join(&entry.blob);
        let ciphertext = std::fs::read(&blob_path).with_context(|| {
            format!(
                "reading the blob for {target} at {} (is the vault complete?)",
                blob_path.display()
            )
        })?;
        let plaintext = crypto::decrypt(&ciphertext, identity)?;
        let digest = hex(&Sha256::digest(&plaintext));
        if digest != entry.sha256 {
            bail!(
                "{target} decrypted to {digest}, but the manifest says {}",
                entry.sha256
            );
        }
        let out = destination.join(target);
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        std::fs::write(&out, &plaintext).with_context(|| format!("writing {}", out.display()))?;
        set_mode(&out, entry.mode);
        Ok(out)
    }

    /// Check that every blob decrypts and matches its recorded hash, without
    /// writing anything.
    ///
    /// # Errors
    ///
    /// Returns an error when a blob is missing, cannot be decrypted, or does
    /// not match its hash.
    pub fn verify(&self, identity: &str) -> Result<usize> {
        for entry in &self.manifest.files {
            let blob_path = self.root.join("store").join(&entry.blob);
            let ciphertext = std::fs::read(&blob_path).with_context(|| {
                format!("reading the blob for {}", entry.target)
            })?;
            let plaintext = crypto::decrypt(&ciphertext, identity)
                .with_context(|| format!("decrypting {}", entry.target))?;
            let digest = hex(&Sha256::digest(&plaintext));
            if digest != entry.sha256 {
                bail!("{} does not match its recorded hash", entry.target);
            }
        }
        Ok(self.manifest.files.len())
    }
}

/// A target has to be a relative path with no way out of the restore root.
fn validate_target(target: &str) -> Result<()> {
    if target.trim().is_empty() {
        bail!("an empty target is not a file path");
    }
    if target.starts_with('/') || target.starts_with('\\') {
        bail!("{target} is absolute; a vault only restores inside its destination");
    }
    if target.contains('\0') {
        bail!("{target} contains a null byte");
    }
    for component in target.split('/') {
        if component == ".." {
            bail!("{target} walks out of the destination with ..");
        }
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(unix)]
fn mode_of(path: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|meta| meta.mode() & 0o777)
}

#[cfg(not(unix))]
fn mode_of(_path: &Path) -> Option<u32> {
    None
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: Option<u32>) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(mode) = mode {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: Option<u32>) {}
