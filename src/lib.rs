//! dotvault: keep dotfiles in a git-friendly vault, encrypted with `age`.

#![deny(missing_docs)]
#![warn(clippy::pedantic)]

pub mod crypto;
pub mod manifest;
pub mod vault;
