# Contributing

Small, focused changes are welcome. This crate is one binary with no runtime dependencies beyond a
Rust toolchain.

## Before you open a pull request

Run what CI runs, from the repository root:

```
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all
cargo build --release
./scripts/e2e.sh
```

`scripts/e2e.sh` builds a real vault in a throwaway `HOME`, restores it into an empty one, and checks
a wrong key and a tampered blob. A change that passes unit tests can still fail there.

## Rules this project will not bend

- **The identity never goes into the vault.** A vault that carries its own key is a plaintext
  repository with extra steps.
- **A target must stay inside the restore root.** `..`, absolute paths and empty targets are refused
  at `add` and again at `restore`, because a manifest is a text file someone else can hand you.
- **A restore verifies before it writes.** The SHA-256 recorded in the manifest is recomputed after
  decryption; a mismatch is an error, not a warning.
- **No new dependency without a reason in the pull request.** The tree is small on purpose.

## Claims need evidence

Every claim in `README.md` or `docs/VERIFICATION.md` should name the command or test that produced it,
and the output belongs in `docs/evidence/`. Performance numbers need the machine and the method next to
them. If something could not be verified, say so in `docs/VERIFICATION.md` instead of leaving the
claim implied.
