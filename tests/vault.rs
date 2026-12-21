//! The promises a vault makes: round trip, wrong key fails, tampering is caught.

use std::path::Path;

use dotvault::crypto;
use dotvault::vault::Vault;

fn write(path: &Path, contents: &[u8]) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    std::fs::write(path, contents).expect("write");
}

#[test]
fn a_file_round_trips_through_the_vault() {
    let dir = tempfile::tempdir().expect("dir");
    let vault_dir = dir.path().join("vault");
    let (mut vault, keypair) = Vault::init(&vault_dir, None).expect("init");
    let keypair = keypair.expect("generated keypair");

    let source = dir.path().join("bashrc");
    write(&source, b"export EDITOR=vim\n");
    vault.add(&source, "home/.bashrc").expect("add");

    let restored_root = dir.path().join("restored");
    let out = vault
        .restore_one("home/.bashrc", &restored_root, &keypair.identity)
        .expect("restore");
    assert_eq!(std::fs::read(&out).expect("read"), b"export EDITOR=vim\n");

    // The blob itself must not contain the plaintext.
    let blob = std::fs::read_dir(vault_dir.join("store"))
        .expect("store")
        .next()
        .expect("one blob")
        .expect("entry")
        .path();
    let bytes = std::fs::read(&blob).expect("blob");
    assert!(
        !bytes.windows(6).any(|window| window == b"EDITOR"),
        "the blob is encrypted"
    );
}

#[test]
fn another_identity_cannot_open_the_vault() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut vault, generated) = Vault::init(&dir.path().join("vault"), None).expect("init");
    assert!(generated.is_some(), "init generates a keypair");
    let source = dir.path().join("id_rsa");
    write(&source, b"secret");
    vault.add(&source, "id_rsa").expect("add");

    let other = crypto::generate().expect("other key");
    let error = vault
        .restore_one("id_rsa", &dir.path().join("out"), &other.identity)
        .expect_err("must fail");
    let text = format!("{error:#}");
    assert!(
        text.contains("not encrypted for that identity") || text.contains("decrypt"),
        "unhelpful error: {text}"
    );
    assert!(
        !dir.path().join("out/id_rsa").exists(),
        "nothing was written"
    );
}

#[test]
fn a_tampered_blob_is_caught_by_verify() {
    let dir = tempfile::tempdir().expect("dir");
    let vault_dir = dir.path().join("vault");
    let (mut vault, keypair) = Vault::init(&vault_dir, None).expect("init");
    let keypair = keypair.expect("keypair");
    let source = dir.path().join("config");
    write(&source, b"line one\nline two\n");
    vault.add(&source, "config").expect("add");

    assert_eq!(vault.verify(&keypair.identity).expect("verify"), 1);

    let blob = std::fs::read_dir(vault_dir.join("store"))
        .expect("store")
        .next()
        .expect("blob")
        .expect("entry")
        .path();
    let mut bytes = std::fs::read(&blob).expect("read");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&blob, bytes).expect("write");

    assert!(
        vault.verify(&keypair.identity).is_err(),
        "a flipped byte must not pass verification"
    );
}

#[test]
fn adding_the_same_target_twice_replaces_it() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut vault, keypair) = Vault::init(&dir.path().join("vault"), None).expect("init");
    let keypair = keypair.expect("keypair");
    let first = dir.path().join("one");
    write(&first, b"first");
    vault.add(&first, "config").expect("add");
    let second = dir.path().join("two");
    write(&second, b"second");
    vault.add(&second, "config").expect("add");

    assert_eq!(vault.manifest.files.len(), 1, "one entry per target");
    let out = vault
        .restore_one("config", &dir.path().join("out"), &keypair.identity)
        .expect("restore");
    assert_eq!(std::fs::read(&out).expect("read"), b"second");
}

#[test]
fn initialising_twice_is_refused() {
    let dir = tempfile::tempdir().expect("dir");
    let vault_dir = dir.path().join("vault");
    Vault::init(&vault_dir, None).expect("first init");
    assert!(Vault::init(&vault_dir, None).is_err(), "must not overwrite");
}

#[test]
fn an_unknown_target_is_an_error_not_a_guess() {
    let dir = tempfile::tempdir().expect("dir");
    let (vault, keypair) = Vault::init(&dir.path().join("vault"), None).expect("init");
    let keypair = keypair.expect("keypair");
    let error = vault
        .restore_one("nothing", &dir.path().join("out"), &keypair.identity)
        .expect_err("must fail");
    assert!(format!("{error:#}").contains("no entry"));
}
