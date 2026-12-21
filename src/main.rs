//! Command line entry point.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};

use dotvault::vault::Vault;

#[derive(Parser)]
#[command(
    name = "dotvault",
    version,
    about = "Keep dotfiles in an age-encrypted vault and restore them with one command"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a vault and, unless given an identity, a new keypair
    Init {
        /// Vault directory
        #[arg(long, default_value = ".dotvault")]
        vault: PathBuf,
        /// Where to write the secret identity (default: $HOME/.config/dotvault/identity.txt)
        #[arg(long)]
        identity_out: Option<PathBuf>,
        /// Print the secret to stdout as well, for a password manager
        #[arg(long)]
        print_identity: bool,
    },
    /// Encrypt a file into the vault
    Add {
        /// Vault directory
        #[arg(long, default_value = ".dotvault")]
        vault: PathBuf,
        /// File to add
        file: PathBuf,
        /// Path to restore it to, relative to the restore root
        #[arg(long)]
        as_target: Option<String>,
    },
    /// List what the vault holds
    List {
        /// Vault directory
        #[arg(long, default_value = ".dotvault")]
        vault: PathBuf,
    },
    /// Decrypt the vault into a directory
    Restore {
        /// Vault directory
        #[arg(long, default_value = ".dotvault")]
        vault: PathBuf,
        /// Directory to restore into, usually a home directory
        #[arg(long)]
        to: PathBuf,
        /// Identity file (default: $DOTVAULT_IDENTITY or ~/.config/dotvault/identity.txt)
        #[arg(long)]
        identity: Option<PathBuf>,
        /// Restore only this target
        #[arg(long)]
        only: Option<String>,
    },
    /// Restore everything and run the vault's bootstrap script, if it has one
    Bootstrap {
        /// Vault directory
        #[arg(long, default_value = ".dotvault")]
        vault: PathBuf,
        /// Directory to set up, usually a home directory
        #[arg(long)]
        to: PathBuf,
        /// Identity file
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Check that every blob decrypts and matches its hash, writing nothing
    Verify {
        /// Vault directory
        #[arg(long, default_value = ".dotvault")]
        vault: PathBuf,
        /// Identity file
        #[arg(long)]
        identity: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("dotvault: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Init {
            vault,
            identity_out,
            print_identity,
        } => {
            let (vault, keypair) = Vault::init(&vault, None)?;
            let recipient = vault.manifest.recipient.clone();
            println!("vault:     {}", vault.root.display());
            println!("recipient: {recipient}");
            if let Some(keypair) = keypair {
                let path = identity_out.unwrap_or_else(default_identity_path);
                write_identity(&path, &keypair.identity)?;
                println!("identity:  {} (mode 600)", path.display());
                if print_identity {
                    println!("{}", keypair.identity);
                } else {
                    println!("the secret is in that file and is not printed here; back it up");
                }
            }
            Ok(())
        }
        Command::Add {
            vault,
            file,
            as_target,
        } => {
            let mut vault = Vault::open(&vault)?;
            let target = as_target.unwrap_or_else(|| {
                file.file_name().map_or_else(
                    || "file".to_string(),
                    |name| name.to_string_lossy().to_string(),
                )
            });
            let entry = vault.add(&file, &target)?;
            println!("added {target} as {} ({})", entry.blob, &entry.sha256[..12]);
            Ok(())
        }
        Command::List { vault } => {
            let vault = Vault::open(&vault)?;
            println!("recipient: {}", vault.manifest.recipient);
            for entry in &vault.manifest.files {
                println!(
                    "{:<32} {} {}",
                    entry.target,
                    &entry.sha256[..12],
                    entry
                        .mode
                        .map_or_else(String::new, |mode| format!("{mode:o}"))
                );
            }
            println!("{} file(s)", vault.manifest.files.len());
            Ok(())
        }
        Command::Restore {
            vault,
            to,
            identity,
            only,
        } => {
            let vault = Vault::open(&vault)?;
            let identity = read_identity(identity.as_deref())?;
            let targets: Vec<String> = match only {
                Some(target) => vec![target],
                None => vault
                    .manifest
                    .files
                    .iter()
                    .map(|entry| entry.target.clone())
                    .collect(),
            };
            if targets.is_empty() {
                println!("the vault is empty; nothing to restore");
                return Ok(());
            }
            for target in &targets {
                let path = vault.restore_one(target, &to, &identity)?;
                println!("restored {}", path.display());
            }
            Ok(())
        }
        Command::Bootstrap {
            vault,
            to,
            identity,
        } => {
            let vault = Vault::open(&vault)?;
            let identity = read_identity(identity.as_deref())?;
            for entry in &vault.manifest.files {
                let path = vault.restore_one(&entry.target, &to, &identity)?;
                println!("restored {}", path.display());
            }
            // A vault may carry `bootstrap.sh`; running it is the whole point of
            // a one-command setup, so it runs last, from the target directory.
            if vault.manifest.entry("bootstrap.sh").is_some() {
                let script = to.join("bootstrap.sh");
                println!("running {}", script.display());
                let status = std::process::Command::new("bash")
                    .arg(&script)
                    .current_dir(&to)
                    .status()
                    .with_context(|| format!("running {}", script.display()))?;
                if !status.success() {
                    bail!("bootstrap.sh exited with {status}");
                }
            } else {
                println!("no bootstrap.sh in the vault; restored files only");
            }
            Ok(())
        }
        Command::Verify { vault, identity } => {
            let vault = Vault::open(&vault)?;
            let identity = read_identity(identity.as_deref())?;
            let count = vault.verify(&identity)?;
            println!("{count} file(s) decrypt and match their recorded hashes");
            Ok(())
        }
    }
}

fn default_identity_path() -> PathBuf {
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from("identity.txt"),
        |home| Path::new(&home).join(".config/dotvault/identity.txt"),
    )
}

fn write_identity(path: &Path, secret: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }
    std::fs::write(path, format!("{secret}\n"))
        .with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting mode on {}", path.display()))?;
    }
    Ok(())
}

fn read_identity(explicit: Option<&Path>) -> Result<String> {
    let path = explicit.map_or_else(
        || std::env::var_os("DOTVAULT_IDENTITY").map_or_else(default_identity_path, PathBuf::from),
        Path::to_path_buf,
    );
    let text = std::fs::read_to_string(&path).with_context(|| {
        format!(
            "reading the identity at {} (use --identity or DOTVAULT_IDENTITY)",
            path.display()
        )
    })?;
    if !text.trim().starts_with("AGE-SECRET-KEY-") {
        bail!("{} does not hold an age identity", path.display());
    }
    Ok(text)
}
