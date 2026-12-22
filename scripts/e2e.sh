#!/usr/bin/env bash
# End-to-end: a real vault in a fresh HOME, a restore into an empty HOME, a
# wrong key, and a tampered blob. Every check runs the real binary.
set -uo pipefail

BIN="${BIN:-target/release/dotvault}"
WORK="$(mktemp -d)"
CHECKS=0
FAILS=0
STATUS=0
OUT=""

check() {
  CHECKS=$((CHECKS + 1))
  if eval "$2"; then
    printf 'ok %02d  %s\n' "$CHECKS" "$1"
  else
    printf 'FAIL %02d  %s\n' "$CHECKS" "$1"
    FAILS=$((FAILS + 1))
  fi
}

trap 'rm -rf "$WORK"' EXIT
set -e
echo "binary: $("$BIN" --version)"

# A fresh HOME for the machine being set up, and one for the vault owner.
export HOME="$WORK/home"
mkdir -p "$HOME"
mkdir -p "$HOME/.ssh"
printf 'Host *\n  ServerAliveInterval 60\n' > "$HOME/.ssh/config"
chmod 600 "$HOME/.ssh/config"
printf 'export EDITOR=vim\n' > "$HOME/.bashrc"

OUT="$("$BIN" init --vault "$WORK/vault" 2>&1)"
check "init creates a vault and a recipient" 'printf "%s" "$OUT" | grep -q "recipient: age1"'
IDENTITY="$HOME/.config/dotvault/identity.txt"
check "the identity is written with mode 600" '[ -f "$IDENTITY" ] && [ "$(stat -c %a "$IDENTITY")" = "600" ]'

"$BIN" add --vault "$WORK/vault" "$HOME/.bashrc" --as-target .bashrc > /dev/null
"$BIN" add --vault "$WORK/vault" "$HOME/.ssh/config" --as-target .ssh/config > /dev/null
OUT="$("$BIN" list --vault "$WORK/vault")"
check "both files are listed" 'printf "%s" "$OUT" | grep -q ".bashrc" && printf "%s" "$OUT" | grep -q ".ssh/config"'
check "the store holds only ciphertext" '! grep -rq "EDITOR=vim" "$WORK/vault/store"'

# A different machine: empty HOME, only the vault and the identity.
export HOME="$WORK/fresh"
mkdir -p "$HOME"
"$BIN" restore --vault "$WORK/vault" --to "$HOME" --identity "$WORK/home/.config/dotvault/identity.txt" > /dev/null
check "the restored files match byte for byte" \
  'cmp -s "$WORK/home/.bashrc" "$HOME/.bashrc" && cmp -s "$WORK/home/.ssh/config" "$HOME/.ssh/config"'
check "the restored ssh config kept mode 600" '[ "$(stat -c %a "$HOME/.ssh/config")" = "600" ]'

OUT="$("$BIN" verify --vault "$WORK/vault" --identity "$WORK/home/.config/dotvault/identity.txt")"
check "verify passes on an untouched vault" 'printf "%s" "$OUT" | grep -q "2 file(s)"'

# A second vault's key must not open the first vault.
"$BIN" init --vault "$WORK/other" > /dev/null 2>&1
set +e
OUT="$("$BIN" restore --vault "$WORK/vault" --to "$WORK/wrong" --identity "$WORK/fresh/.config/dotvault/identity.txt" 2>&1)"
STATUS=$?
set -e
check "a wrong identity fails and writes nothing" '[ "$STATUS" -eq 2 ] && [ ! -e "$WORK/wrong/.bashrc" ]'

# Tamper with one blob: verification must notice.
BLOB=$(ls "$WORK/vault/store" | head -1)
printf 'x' >> "$WORK/vault/store/$BLOB"
set +e
"$BIN" verify --vault "$WORK/vault" --identity "$WORK/home/.config/dotvault/identity.txt" > /dev/null 2>&1
STATUS=$?
set -e
check "a tampered blob fails verification" '[ "$STATUS" -eq 2 ]'

# A target that tries to escape the restore root must be refused, because a
# vault is a file someone else can hand you.
set +e
"$BIN" add --vault "$WORK/vault" "$WORK/home/.bashrc" --as-target ../../escaped > /dev/null 2>&1
STATUS=$?
set -e
check "a target that walks out of the destination is refused" '[ "$STATUS" -eq 2 ] && [ ! -e "$WORK/escaped" ] && [ ! -e "$WORK/home/escaped" ]'

# One-command bootstrap: restore plus the vault's own bootstrap script.
export HOME="$WORK/home"
printf '#!/usr/bin/env bash\nset -eu\ntouch "$HOME/.bootstrapped"\n' > "$HOME/bootstrap.sh"
"$BIN" add --vault "$WORK/bootstrap-vault" "$HOME/.bashrc" --as-target .bashrc > /dev/null 2>&1 || true
"$BIN" init --vault "$WORK/bootstrap-vault" > /dev/null
"$BIN" add --vault "$WORK/bootstrap-vault" "$HOME/.bashrc" --as-target .bashrc > /dev/null
"$BIN" add --vault "$WORK/bootstrap-vault" "$HOME/bootstrap.sh" --as-target bootstrap.sh > /dev/null
export HOME="$WORK/third"
mkdir -p "$HOME"
OUT="$("$BIN" bootstrap --vault "$WORK/bootstrap-vault" --to "$HOME" --identity "$WORK/home/.config/dotvault/identity.txt" 2>&1)"
check "bootstrap restores and runs the vault's script" '[ -f "$HOME/.bashrc" ] && [ -f "$HOME/.bootstrapped" ]'

set +e
"$BIN" list --vault "$WORK/missing" > /dev/null 2>&1
STATUS=$?
set -e
check "a missing vault is a clean failure" '[ "$STATUS" -eq 2 ]'

echo "----"
echo "e2e: $CHECKS checks, $FAILS failures"
[ "$FAILS" -eq 0 ]
