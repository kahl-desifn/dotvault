//! Edge cases from the audit: paths that escape, empty and binary files,
//! hand-edited manifests, and missing blobs.

use std::path::Path;

use dotvault::crypto;
use dotvault::manifest::Manifest;
use dotvault::vault::Vault;

fn write(path: &Path, contents: &[u8]) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
    std::fs::write(path, contents).expect("write");
}

fn vault_with_one_file(dir: &Path) -> (Vault, crypto::Keypair) {
    let (mut vault, keypair) = Vault::init(&dir.join("vault"), None).expect("init");
    let keypair = keypair.expect("keypair");
    let source = dir.join("source");
    write(&source, b"content\n");
    vault.add(&source, "config/app.conf").expect("add");
    (vault, keypair)
}

#[test]
fn a_target_that_walks_out_of_the_destination_is_refused() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut vault, _keypair) = vault_with_one_file(dir.path());
    let source = dir.path().join("payload");
    write(&source, b"payload");
    for target in ["../escape", "a/../../escape", "/etc/passwd", ""] {
        assert!(
            vault.add(&source, target).is_err(),
            "{target:?} must be refused"
        );
    }
}

#[test]
fn a_hand_edited_manifest_cannot_escape_either() {
    let dir = tempfile::tempdir().expect("dir");
    let (vault, keypair) = vault_with_one_file(dir.path());
    let mut manifest = Manifest::load(&vault.root).expect("manifest");
    let mut entry = manifest.files[0].clone();
    entry.target = "../../escape".to_string();
    manifest.files.push(entry);
    manifest.save(&vault.root).expect("save");
    let reopened = Vault::open(&vault.root).expect("open");

    let error = reopened
        .restore_one("../../escape", &dir.path().join("dest"), &keypair.identity)
        .expect_err("must be refused");
    assert!(
        format!("{error:#}").contains("walks out"),
        "error: {error:#}"
    );
    assert!(!dir.path().join("escape").exists());
}

#[test]
fn an_empty_file_round_trips() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut vault, keypair) = Vault::init(&dir.path().join("vault"), None).expect("init");
    let keypair = keypair.expect("keypair");
    let source = dir.path().join("empty");
    write(&source, b"");
    vault.add(&source, "empty").expect("add");
    let out = vault
        .restore_one("empty", &dir.path().join("out"), &keypair.identity)
        .expect("restore");
    assert_eq!(std::fs::read(&out).expect("read").len(), 0);
}

#[test]
fn a_binary_file_round_trips_byte_for_byte() {
    let dir = tempfile::tempdir().expect("dir");
    let (mut vault, keypair) = Vault::init(&dir.path().join("vault"), None).expect("init");
    let keypair = keypair.expect("keypair");
    let bytes: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
    let source = dir.path().join("blob.bin");
    write(&source, &bytes);
    vault.add(&source, "blob.bin").expect("add");
    let out = vault
        .restore_one("blob.bin", &dir.path().join("out"), &keypair.identity)
        .expect("restore");
    assert_eq!(std::fs::read(&out).expect("read"), bytes);
}

#[test]
fn a_missing_blob_names_the_target_it_cannot_restore() {
    let dir = tempfile::tempdir().expect("dir");
    let (vault, keypair) = vault_with_one_file(dir.path());
    let blob = vault.root.join("store").join(&vault.manifest.files[0].blob);
    std::fs::remove_file(&blob).expect("remove blob");

    let error = vault
        .restore_one(
            "config/app.conf",
            &dir.path().join("out"),
            &keypair.identity,
        )
        .expect_err("must fail");
    assert!(
        format!("{error:#}").contains("config/app.conf"),
        "error should name the blob it could not read: {error:#}"
    );
}

#[test]
fn a_restore_over_an_existing_file_replaces_it() {
    let dir = tempfile::tempdir().expect("dir");
    let (vault, keypair) = vault_with_one_file(dir.path());
    let destination = dir.path().join("dest");
    write(&destination.join("config/app.conf"), b"old content\n");
    vault
        .restore_one("config/app.conf", &destination, &keypair.identity)
        .expect("restore");
    assert_eq!(
        std::fs::read(destination.join("config/app.conf")).expect("read"),
        b"content\n"
    );
}
