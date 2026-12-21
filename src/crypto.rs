//! Encryption with `age` (X25519 recipients).

use std::io::{Read, Write};

use age::secrecy::ExposeSecret;
use anyhow::{anyhow, Context, Result};

/// A fresh identity and its public recipient, as text.
#[derive(Debug, Clone)]
pub struct Keypair {
    /// `AGE-SECRET-KEY-1...`
    pub identity: String,
    /// `age1...`
    pub recipient: String,
}

/// Generate a new keypair.
///
/// # Errors
///
/// Returns an error when the identity cannot be rendered as text.
pub fn generate() -> Result<Keypair> {
    let identity = age::x25519::Identity::generate();
    let recipient = identity.to_public().to_string();
    let secret = identity.to_string();
    Ok(Keypair {
        identity: secret.expose_secret().to_string(),
        recipient,
    })
}

/// Encrypt `plaintext` for `recipient`.
///
/// # Errors
///
/// Returns an error when the recipient is not a valid `age` recipient or the
/// encryption fails.
pub fn encrypt(plaintext: &[u8], recipient: &str) -> Result<Vec<u8>> {
    let recipient: age::x25519::Recipient = recipient
        .parse()
        .map_err(|err| anyhow!("not an age recipient ({recipient}): {err}"))?;
    let encryptor =
        age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
            .context("building the encryptor")?;
    let mut ciphertext = Vec::new();
    let mut writer = encryptor
        .wrap_output(&mut ciphertext)
        .context("starting encryption")?;
    writer.write_all(plaintext).context("writing plaintext")?;
    writer.finish().context("finishing encryption")?;
    Ok(ciphertext)
}

/// Decrypt `ciphertext` with `identity`.
///
/// # Errors
///
/// Returns an error when the identity is not valid or the file was not
/// encrypted for it.
pub fn decrypt(ciphertext: &[u8], identity: &str) -> Result<Vec<u8>> {
    let identity: age::x25519::Identity = identity
        .trim()
        .parse()
        .map_err(|err| anyhow!("not an age identity: {err}"))?;
    let decryptor = age::Decryptor::new(ciphertext).context("reading the age header")?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&identity as &dyn age::Identity))
        .map_err(|err| anyhow!("this file was not encrypted for that identity: {err}"))?;
    let mut plaintext = Vec::new();
    reader.read_to_end(&mut plaintext).context("decrypting")?;
    Ok(plaintext)
}
