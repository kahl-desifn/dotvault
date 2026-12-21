# Verification log

Every claim here comes from a command run in this environment. Raw output is in `docs/evidence/`.

## What was verified

| Claim | How | Evidence |
| --- | --- | --- |
| `init` creates a vault and a recipient | real binary in a temp `HOME` | `docs/evidence/e2e.txt` check 01 |
| The identity file is written with mode 600 | `stat -c %a` on the generated file | `docs/evidence/e2e.txt` check 02 |
| Added files are listed | `dotvault list` | `docs/evidence/e2e.txt` check 03 |
| The store holds ciphertext only | `grep -r` for the plaintext inside `store/` finds nothing | `docs/evidence/e2e.txt` check 04 |
| Restore reproduces the files byte for byte | `cmp` against the originals in a second, empty `HOME` | `docs/evidence/e2e.txt` check 05 |
| Modes survive the round trip | the restored ssh config is still 600 | `docs/evidence/e2e.txt` check 06 |
| `verify` passes on an untouched vault | `dotvault verify` reports 2 files | `docs/evidence/e2e.txt` check 07 |
| A wrong identity fails and writes nothing | second vault's key used against the first vault | `docs/evidence/e2e.txt` check 08 |
| A tampered blob fails verification | one byte appended to a blob, `verify` exits 2 | `docs/evidence/e2e.txt` check 09 |
| `bootstrap` restores and runs `bootstrap.sh` | script that touches a marker file, run in a clean directory | `docs/evidence/e2e.txt` check 10 |
| A missing vault is a clean failure | `list` on a directory that is not a vault | `docs/evidence/e2e.txt` check 11 |
| Round trip, wrong key and tampering hold as unit tests too | `tests/vault.rs` | `docs/evidence/tests.txt` |
| The blob is really encrypted | the test reads the blob bytes and asserts the plaintext is not in them | `tests/vault.rs::a_file_round_trips_through_the_vault` |

## Not verified

- **Windows and macOS.** No machine to run them on; modes are Unix-only by design and the Windows
  build is only smoke-tested with `--version` in the release workflow.
- **A real dotfiles repository over time.** Everything here is one init, a few adds and a restore. A
  vault with hundreds of files, or a merge conflict in `dotvault.json`, has not been tried.
- **`age` interoperability with the `age` CLI.** The crate implements the format, but no file written
  here was decrypted with the upstream `age` binary, because it is not installed in this environment.

## Research Protocol notes

- **The identity stays out of the vault.** A vault that ships its own key is a plaintext repository
  with extra steps. `init` writes the secret to `~/.config/dotvault/identity.txt` with mode 600 and
  prints only the recipient.
- **Verification is a hash, not a promise.** Every entry records the SHA-256 of the plaintext, and
  both `restore` and `verify` recompute it after decrypting, so a corrupted or swapped blob is caught
  instead of being written to a home directory.
- **Blobs are content-addressed.** The blob name is the plaintext hash, so adding the same file twice
  stores one blob, and a diff of `store/` shows exactly which contents changed.

## Known limits at 0.1.0

- Manifest in plain text: names, sizes and hashes are visible.
- No git integration, no passphrase identities, no directory globs.
- Modes on Unix only.
