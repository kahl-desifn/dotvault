# dotvault

Keep your dotfiles in a git repository that is safe to push: every file is encrypted with `age`, the
manifest is readable, and setting up a new machine is one command.

```
$ dotvault init --vault ~/dotfiles
vault:     /home/you/dotfiles
recipient: age1qvz8n4k2m...
identity:  /home/you/.config/dotvault/identity.txt (mode 600)

$ dotvault add --vault ~/dotfiles ~/.bashrc --as-target .bashrc
$ dotvault add --vault ~/dotfiles ~/.ssh/config --as-target .ssh/config
$ dotvault bootstrap --vault ~/dotfiles --to ~        # on the new machine
restored /home/you/.bashrc
restored /home/you/.ssh/config
no bootstrap.sh in the vault; restored files only
```

## Why

Dotfiles repositories are usually either public (so no secrets) or a second private repo nobody can
review. dotvault keeps the names, hashes and modes in plain JSON, so a diff is readable, and keeps the
contents in `age` ciphertext, so an API key in `~/.config/foo/env` is not in the repository.

## Install

Download the archive for your platform from the
[latest release](https://github.com/kahl-desifn/dotvault/releases/latest). Linux builds are static musl
binaries; Windows builds are `x86_64-pc-windows-msvc`. macOS builds are not published because the
macOS runners for this repository are cancelled in the queue. Build from source with
`cargo build --release` (Rust 1.89 or newer).

## Commands

| Command | What it does |
| --- | --- |
| `dotvault init --vault DIR` | Create a vault and a keypair; the secret goes to `~/.config/dotvault/identity.txt` with mode 600 |
| `dotvault add --vault DIR FILE --as-target PATH` | Encrypt a file into the vault under `PATH` |
| `dotvault list --vault DIR` | Show the recipient and the tracked targets with their hashes and modes |
| `dotvault restore --vault DIR --to DIR` | Decrypt everything into a directory (`--only PATH` for one file) |
| `dotvault bootstrap --vault DIR --to DIR` | Restore, then run the vault's `bootstrap.sh` if it has one |
| `dotvault verify --vault DIR` | Decrypt every blob and check it against its recorded SHA-256, writing nothing |

The identity is read from `--identity`, else `$DOTVAULT_IDENTITY`, else `~/.config/dotvault/identity.txt`.

## Layout

```mermaid
flowchart LR
    F[file on disk] -->|sha256 + age encrypt| S[(vault/store/<hash>.age)]
    F -->|target, hash, mode| M[vault/dotvault.json]
    M -->|plain text, reviewable| G[git]
    S -->|ciphertext only| G
    K[identity.txt, mode 600, never in the vault] -->|decrypt| R[restore / bootstrap]
    S --> R
```

- `dotvault.json` holds the recipient and one entry per file: target, blob name, SHA-256, mode.
- `store/` holds one `<sha256>.age` blob per file, so adding the same content twice stores it once.
- The identity never goes into the vault. Losing it means losing the vault; that is the trade for not
  shipping a key with the ciphertext.

## What is verified

Round trip in a fresh `HOME`, a wrong identity failing without writing anything, a flipped byte in a
blob failing `verify`, and a `bootstrap.sh` running on a clean directory. The commands and their
output are in `docs/evidence/`; `docs/VERIFICATION.md` lists what has and has not been checked.

## Performance

Against the release binary, one process per command, warm page cache:

| Operation | Time |
| --- | --- |
| `add` a 1 MiB file | 6 ms |
| `restore` a 1 MiB file | 6 ms |
| `add` 100 small files | 178 ms total (~1.8 ms each, one process and one manifest write per file) |
| `restore` 101 files | 16 ms |

A single-file add is dominated by process start and the `age` header, not the payload. The vault for
1 MiB of content plus 100 tiny files is 1.5 MB. Method and fixture: `docs/bench.txt`.

## Limits

- The manifest is not encrypted: file names, sizes and hashes are visible. That is deliberate, and it
  is the one thing to know before putting a vault in a public repository.
- No `git` integration yet: the vault is a directory you commit yourself.
- No passphrase-protected identities; `age` passphrase encryption is not exposed.
- Modes are restored on Unix only; Windows has no mode bits.
- No conflict handling: `add` replaces the entry for a target.

## Roadmap

- `dotvault sync`: commit and push the vault with a message that lists what changed.
- `dotvault diff`: compare the vault against the current machine and report drift.
- Passphrase identities (`age -p` style), so a keypair is not required.
- Symlinked targets and directory globs.

## Development

```
cargo test --all
cargo clippy --all-targets --all-features -- -D warnings
./scripts/e2e.sh
```

MIT licensed.
